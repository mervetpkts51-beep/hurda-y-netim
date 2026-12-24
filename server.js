const express = require('express');
const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');
const app = express();
const db = new Database(process.env.DB_FILE || 'hurda.sqlite');
const PORT = process.env.PORT || 3000;
const COOKIE_NAME = 'hurda_sid';
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');

app.disable('x-powered-by');
app.use(express.json({limit:'100kb'}));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, name TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS tx(id INTEGER PRIMARY KEY, type TEXT NOT NULL, item TEXT, qty REAL DEFAULT 0, price REAL DEFAULT 0, amount REAL DEFAULT 0, person TEXT, note TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY, category TEXT, amount REAL, person TEXT, note TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
`);
function addColumn(table, column, definition) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(x => x.name);
  if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}
addColumn('tx','created_by','INTEGER REFERENCES users(id)');
addColumn('expenses','created_by','INTEGER REFERENCES users(id)');
const now=()=>new Date().toISOString();
const hashPassword=(password,salt=crypto.randomBytes(16).toString('hex'))=>({salt,hash:crypto.scryptSync(password,salt,64).toString('hex')});
function verifyPassword(password, stored) {
  const [salt, expected] = String(stored).split(':');
  if (!salt || !expected) return false;
  const actual = crypto.scryptSync(password,salt,64);
  const expectedBuf = Buffer.from(expected,'hex');
  return actual.length === expectedBuf.length && crypto.timingSafeEqual(actual,expectedBuf);
}
function sign(token){return crypto.createHmac('sha256',SECRET).update(token).digest('hex');}
function parseCookies(req){const out={};(req.headers.cookie||'').split(';').forEach(x=>{const i=x.indexOf('=');if(i>0)out[x.slice(0,i).trim()]=decodeURIComponent(x.slice(i+1).trim())});return out;}
function setSession(res,userId){
  const token=crypto.randomBytes(32).toString('hex');
  const tokenHash=crypto.createHash('sha256').update(token).digest('hex');
  const expires=Date.now()+7*24*60*60*1000;
  db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').run(tokenHash,userId,expires);
  const value=token+'.'+sign(token);
  res.setHeader('Set-Cookie',`${COOKIE_NAME}=${encodeURIComponent(value)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${7*24*60*60}${process.env.NODE_ENV==='production'?'; Secure':''}`);
}
function clearSession(req,res){
  const c=parseCookies(req)[COOKIE_NAME];
  if(c){const token=c.split('.')[0];if(token)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(crypto.createHash('sha256').update(token).digest('hex'));}
  res.setHeader('Set-Cookie',`${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${process.env.NODE_ENV==='production'?'; Secure':''}`);
}
function currentUser(req){
  const value=parseCookies(req)[COOKIE_NAME]; if(!value)return null;
  const [token,signature]=value.split('.'); if(!token||!signature)return null;
  const a=Buffer.from(signature),b=Buffer.from(sign(token));
  if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return null;
  const tokenHash=crypto.createHash('sha256').update(token).digest('hex');
  const row=db.prepare('SELECT u.id,u.username,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').get(tokenHash);
  if(!row||row.expires_at<Date.now()){db.prepare('DELETE FROM sessions WHERE token_hash=?').run(tokenHash);return null;}
  return {id:row.id,username:row.username};
}
app.get('/api/auth/status',(req,res)=>{
  const count=db.prepare('SELECT COUNT(*) n FROM users').get().n;
  res.json({setupRequired:count===0,user:currentUser(req),userCount:count});
});
app.post('/api/auth/setup',(req,res)=>{
  if(db.prepare('SELECT COUNT(*) n FROM users').get().n!==0)return res.status(409).json({error:'İlk kurulum zaten tamamlanmış. Giriş yapın.'});
  const username=String(req.body.username||'').trim(); const password=String(req.body.password||'');
  if(!/^[a-zA-Z0-9_.-]{3,30}$/.test(username)||password.length<10)return res.status(400).json({error:'Kullanıcı adı 3-30 karakter olmalı; şifre en az 10 karakter olmalı.'});
  const h=hashPassword(password); const result=db.prepare('INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)').run(username,`${h.salt}:${h.hash}`,now());
  setSession(res,result.lastInsertRowid);res.json({ok:true});
});
app.post('/api/auth/login',(req,res)=>{
  const username=String(req.body.username||'').trim(); const password=String(req.body.password||'');
  const user=db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if(!user||!verifyPassword(password,user.password_hash))return res.status(401).json({error:'Kullanıcı adı veya şifre hatalı.'});
  setSession(res,user.id);res.json({ok:true});
});
app.post('/api/auth/logout',(req,res)=>{clearSession(req,res);res.json({ok:true});});
function authRequired(req,res,next){req.user=currentUser(req);if(!req.user)return res.status(401).json({error:'Oturum açmanız gerekiyor.'});next();}
app.use('/api', (req,res,next)=>{if(['/api/auth/status','/api/auth/setup','/api/auth/login','/api/auth/logout'].includes(req.originalUrl.split('?')[0]))return next();authRequired(req,res,next);});
app.get('/api/users',(req,res)=>res.json(db.prepare('SELECT id,username,created_at FROM users ORDER BY id').all()));
app.post('/api/users',(req,res)=>{
  if(db.prepare('SELECT COUNT(*) n FROM users').get().n>=2)return res.status(400).json({error:'Bu sürümde en fazla iki kullanıcı hesabı açılabilir.'});
  const username=String(req.body.username||'').trim(),password=String(req.body.password||'');
  if(!/^[a-zA-Z0-9_.-]{3,30}$/.test(username)||password.length<10)return res.status(400).json({error:'Kullanıcı adı 3-30 karakter olmalı; şifre en az 10 karakter olmalı.'});
  const h=hashPassword(password);try{db.prepare('INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)').run(username,`${h.salt}:${h.hash}`,now());res.json({ok:true});}catch(e){res.status(400).json({error:'Bu kullanıcı adı kullanılıyor.'});}
});
const seed=db.prepare('INSERT OR IGNORE INTO items(name) VALUES(?)');
['Demir','DKP','Ekstra','Bakır','Soyma bakır','Kablo','Sarı','Alüminyum','Krom','Kurşun','Akü','Plastik','Kağıt','Diğer'].forEach(x=>seed.run(x));
app.get('/api/items',(q,s)=>s.json(db.prepare('SELECT name FROM items ORDER BY name').all().map(x=>x.name)));
app.post('/api/items',(q,s)=>{try{db.prepare('INSERT INTO items(name) VALUES(?)').run(String(q.body.name||'').trim());s.json({ok:true})}catch(e){s.status(400).json({error:'Bu malzeme zaten kayıtlı veya ad geçersiz.'})}});
app.post('/api/tx',(q,s)=>{
 const {type,item,qty,price,person='',note=''}=q.body;
 if(!['alis','satis'].includes(type)||!item||!(+qty>0)||!(+price>=0))return s.status(400).json({error:'Malzeme, kilo ve fiyatı kontrol edin.'});
 if(type==='satis' && stock(item).qty < +qty)return s.status(400).json({error:`Yetersiz stok. Mevcut: ${stock(item).qty.toFixed(2)} kg`});
 db.prepare('INSERT INTO tx(type,item,qty,price,amount,person,note,created_at,created_by) VALUES(?,?,?,?,?,?,?,?,?)').run(type,item,+qty,+price,+qty*+price,String(person),String(note),now(),q.user.id);
 s.json({ok:true});
});
app.post('/api/expense',(q,s)=>{
 const {category,amount,person='',note=''}=q.body;
 if(!category||!(+amount>0))return s.status(400).json({error:'Gider türü ve tutarı girin.'});
 db.prepare('INSERT INTO expenses(category,amount,person,note,created_at,created_by) VALUES(?,?,?,?,?,?)').run(category,+amount,String(person),String(note),now(),q.user.id);s.json({ok:true});
});
function stock(item){const rows=db.prepare('SELECT type,qty,price FROM tx WHERE item=? ORDER BY id').all(item);let qty=0,cost=0;for(const r of rows){if(r.type==='alis'){let total=qty*cost+r.qty*r.price;qty+=r.qty;cost=qty?total/qty:0;}else{qty-=r.qty;if(qty<0)qty=0;}}return {qty,cost};}
function report(start,end){
 const txs=db.prepare('SELECT * FROM tx WHERE created_at>=? AND created_at<? ORDER BY created_at').all(start,end);
 const ex=db.prepare('SELECT * FROM expenses WHERE created_at>=? AND created_at<?').all(start,end);
 let sales=0,purchases=0,cogs=0,items={};
 for(const t of txs){if(!items[t.item])items[t.item]=stockAt(t.item,start);let x=items[t.item];if(t.type==='alis'){let v=x.qty*x.cost+t.qty*t.price;x.qty+=t.qty;x.cost=x.qty?v/x.qty:0;purchases+=t.amount;}else{sales+=t.amount;cogs+=t.qty*x.cost;x.qty-=t.qty;}}
 const expenses=ex.reduce((a,x)=>a+x.amount,0);return {sales,purchases,cogs,gross:sales-cogs,expenses,net:sales-cogs-expenses,expenseRows:ex,transactions:txs};
}
function stockAt(item,at){const rows=db.prepare('SELECT type,qty,price FROM tx WHERE item=? AND created_at<? ORDER BY created_at,id').all(item,at);let qty=0,cost=0;for(const r of rows){if(r.type==='alis'){let v=qty*cost+r.qty*r.price;qty+=r.qty;cost=qty?v/qty:0;}else qty-=r.qty;}return {qty,cost};}
app.get('/api/summary',(q,s)=>{const items=db.prepare('SELECT name FROM items ORDER BY name').all().map(x=>{let z=stock(x.name);return {name:x.name,qty:z.qty,value:z.qty*z.cost}});const today=new Date();const d=new Date(today);d.setHours(0,0,0,0);const day=report(d.toISOString(),new Date(d.getTime()+86400000).toISOString());const total=items.reduce((a,x)=>a+x.qty,0),stockValue=items.reduce((a,x)=>a+x.value,0);s.json({items,stockTotal:total,stockValue,day:{sales:day.sales,purchases:day.purchases,expenses:day.expenses,net:day.net}});});
app.get('/api/report',(q,s)=>{const period=q.query.period||'month',nowD=new Date();let start=new Date(nowD),end=new Date(nowD);if(period==='day'){start.setHours(0,0,0,0);end=new Date(start);end.setDate(end.getDate()+1);}else if(period==='week'){start.setHours(0,0,0,0);start.setDate(start.getDate()-((start.getDay()+6)%7));end=new Date(start);end.setDate(end.getDate()+7);}else{start=new Date(nowD.getFullYear(),nowD.getMonth(),1);end=new Date(nowD.getFullYear(),nowD.getMonth()+1,1);}const r=report(start.toISOString(),end.toISOString());const daily=db.prepare(`SELECT substr(created_at,1,10) day,SUM(CASE WHEN type='alis' THEN qty ELSE 0 END) incoming,SUM(CASE WHEN type='satis' THEN qty ELSE 0 END) outgoing,SUM(CASE WHEN type='satis' THEN amount ELSE 0 END) sales FROM tx WHERE created_at>=? AND created_at<? GROUP BY day ORDER BY day`).all(start.toISOString(),end.toISOString());const byItem=db.prepare(`SELECT item,SUM(CASE WHEN type='alis' THEN qty ELSE 0 END) incoming,SUM(CASE WHEN type='satis' THEN qty ELSE 0 END) outgoing FROM tx WHERE created_at>=? AND created_at<? GROUP BY item`).all(start.toISOString(),end.toISOString());s.json({...r,daily,byItem,start:start.toISOString(),end:end.toISOString()});});
app.get('/api/history',(q,s)=>s.json(db.prepare('SELECT tx.*,users.username AS created_by_name FROM tx LEFT JOIN users ON users.id=tx.created_by ORDER BY tx.id DESC LIMIT 30').all()));
app.get('/api/expenses',(q,s)=>s.json(db.prepare('SELECT expenses.*,users.username AS created_by_name FROM expenses LEFT JOIN users ON users.id=expenses.created_by ORDER BY expenses.id DESC LIMIT 30').all()));
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
const server=app.listen(PORT,()=>console.log(`Hurda Yönetim 2.0 hazır: ${PORT}`));
process.on('SIGINT',()=>{db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());server.close(()=>{db.close();process.exit(0)});});
