# Hurda Yönetim 2.0 — iki kullanıcılı sürüm

## Özellikler
- Alış, satış, gider, stok, günlük/haftalık/aylık rapor ve işlem geçmişi.
- İki ayrı kullanıcı hesabı; iki hesap aynı işletme verilerini görür ve aynı işlemleri yapabilir.
- Şifreler Node.js `scrypt` ile tuzlanarak hashlenir; parolalar düz metin saklanmaz.
- Oturum çerezi HttpOnly ve SameSite=Strict; API uçları oturum gerektirir.
- Yeni alış, satış ve gider kayıtlarında işlemi yapan hesap tutulur.
- Eski SQLite kayıtları korunur; `created_by` alanları otomatik ve geriye uyumlu eklenir. Önceden girilmiş kayıtlar geçmişte “Eski kayıt” olarak görünür.

## Kurulum
Gereksinim: Node.js 20 veya üzeri.

```bash
npm install
npm start
```
Tarayıcıdan `http://localhost:3000` adresini açın. İlk açılışta ilk kullanıcı hesabını oluşturun. Ardından uygulamadaki **Hesaplar** bölümünden ikinci hesabı oluşturun. Kullanıcı adı 3-30 karakter (İngilizce harf, rakam, _, ., -); şifre en az 10 karakter olmalıdır.

## Önemli güvenlik ve kullanım notları
- Bu ZIP yerel uygulama kodudur; kendi başına internette yayınlanmış değildir. iPhone ve tabletin aynı veriyi görmesi için uygulamanın internete açık, güvenli bir sunucuda çalışması ve her iki cihazın aynı adrese bağlanması gerekir.
- İnternete açmadan önce HTTPS kullanın ve `SESSION_SECRET` ortam değişkenini uzun, rastgele ve kalıcı bir değer olarak ayarlayın. `NODE_ENV=production` ayarı Secure çerezini etkinleştirir.
- `hurda.sqlite`, `hurda.sqlite-wal` ve `hurda.sqlite-shm` dosyalarını canlı kullanım sırasında elle kopyalamayın. Yedek için uygulamayı durdurup veritabanı dosyasını kopyalayın veya SQLite online backup kullanın. Yedekleri güvenli yerde saklayın.
- Veritabanı varsayılan olarak uygulamanın çalışma klasöründe `hurda.sqlite` adını alır. Sunucuda kalıcı disk kullanın; geçici dosya sistemine güvenmeyin.
- İkinci hesap yalnızca oturum açmış bir kullanıcı tarafından oluşturulabilir; bu sürüm en fazla iki kullanıcıya izin verir. Hesaplar eşit işletme yetkisine sahiptir.
- Bu sürümde müşteri bazlı özel fiyat, cari hesap, personel bakiye/avans takibi ve otomatik bildirimler henüz eklenmemiştir.
- Gerçek işletme verisi girmeden önce örnek kayıtlarla test edin ve düzenli yedek alın.

## Eski veritabanı
Önceki `hurda.sqlite` dosyanız varsa aynı dosyayı `DB_FILE` ile gösterdiğiniz konumda kullanın. Uygulama tabloları ve kullanıcı/işlem sahibi alanlarını açılışta ekler; var olan alış/satış/gider kayıtlarını silmez. İlk çalıştırmadan önce veritabanının ayrı bir yedeğini alın.
