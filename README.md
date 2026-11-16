# Ustaarı

Uygulama Node.js 20.9+, Express 5 ve MySQL kullanır. Web sayfaları `public/` klasöründen, API ise `server.js` dosyasından sunulur.

## Yerel kurulum

1. Node.js 20.9 veya üzerini ve MySQL'i kurun.
2. Önce veritabanınızın yedeğini alın. Daha önce uygulanmadıysa `migrations/001-security-and-password-reset.sql` dosyasını mevcut uygulama veritabanında **bir kez** çalıştırın; bu migration tekrar çalıştırılmak için tasarlanmamıştır. Ardından `migrations/002-reviews-and-portfolio.sql` dosyasını çalıştırın; değerlendirme ve portfolyo tablolarını ekler ve tekrar çalıştırılabilir.
3. `.env.example` dosyasını `.env` olarak kopyalayın; DB erişimini, 32 bayttan uzun rastgele `JWT_SECRET` değerini ve 16–128 bayt arası `ADMIN_PASSWORD` değerini kendiniz belirleyin. Var olan `.env` dosyanızın üstüne yazmayın.
4. `APP_ORIGIN` değerini sitenin tam adresine ayarlayın. Yerel geliştirmede gerçek e-posta göndermeden doğrulama ve parola yenileme bağlantılarını denemek için `.env` içinde `DEV_EMAIL_CAPTURE=true` yapın; bağlantıları `/dev-mailbox.html` sayfasında görüntüleyin. Canlı ortamda bu özellik otomatik kapanır. Gerçek e-posta gönderimi için Resend hesabı açıp gönderici alan adınızı doğrulayın ve `RESEND_API_KEY` ile `EMAIL_FROM` değerlerini tanımlayın.
5. `npm start` komutuyla başlatın, ardından `APP_ORIGIN` adresini açın. `/` ve `/index.html` herkese açık hizmetler vitrini `/hizmetler.html` sayfasına yönlenir; giriş/üyelik formu `/giris.html` adresindedir.

Veritabanında `kullanicilar`, `dukkanlar` ve `randevular` tablolarının `server.js` içindeki kolonları içermesi gerekir. İlk sürüm tablolarının şeması projede bulunmadığından mevcut tablolar otomatik değiştirilmez.

`public/kvkk-aydinlatma.html`, `gizlilik.html`, `cerez-politikasi.html` ve `kullanim-kosullari.html` yasal metin taslaklarıdır. Köşeli alanları veri sorumlusunun gerçek bilgileri, saklama süreleri ve hizmet sağlayıcı/ülke bilgileriyle doldurun; özellikle yurt dışı veri aktarımının hukuki mekanizmasını doğrulamadan canlı yayına almayın. Hesap türü müşteri veya dükkan sahibi olarak seçilebilir; mevcut hesapta farklı tür seçilirse değişiklik kullanıcı onayından sonra yapılır.

## Yayına alma

Siteyi HTTPS üzerinden yayınlayın; `NODE_ENV=production`, HTTPS `APP_ORIGIN`, `DB_SSL=true`, `RESEND_API_KEY` ve doğrulanmış gönderici `EMAIL_FROM` ayarlarını yapın. Birden fazla Node örneği çalıştırıyorsanız her birine aynı TLS korumalı `REDIS_URL` verin; `RATE_LIMIT_REDIS_REQUIRED=true` ayarı Redis eksikken başlamayı önler. Veritabanı özel bir sertifika otoritesi kullanıyorsa `DB_SSL_CA` ile CA dosyasını belirtin. TLS'i web sunucusunda/ters vekilde ve MySQL bağlantısında etkinleştirin. Uygulama veritabanı kullanıcısına sadece gereken tablolarda gereken izinleri verin. `.env` dosyasını depoya koymayın; yönetici parolasını tarayıcıya veya kaynak koda eklemeyin.

Portfolyo fotoğrafları sunucunun `uploads/portfolio` klasörüne dönüştürülmüş WebP olarak yazılır. Veritabanı yedeğiyle birlikte bu klasörü de yedekleyin. Bu depolama tek sunucunun kalıcı diski içindir; birden fazla makineye ölçeklenirken ortak S3 uyumlu görsel deposuna geçin. Hız sınırları Redis URL ayarlıysa tüm sunucu örnekleri arasında paylaşılır; yerel geliştirmede süreç içi bellek kullanılır.

Bu güncelleme mevcut hesapları doğrulanmış kabul eder; mevcut kullanıcı kayıtları korunur. Yeni parola hesapları e-posta doğrulaması bitmeden giriş yapamaz. Parola yenileme bağlantısı 30 dakika geçerlidir, tek kullanımlıktır ve mevcut oturumları kapatır. E-posta değişikliği mevcut parolayı ve yeni adrese gönderilen doğrulamayı gerektirir. Yerel `.env` dosyasında `APP_ORIGIN` tanımlıdır; kayıt doğrulama ve parola yenileme e-postalarını etkinleştirmek için Resend'den alınan `RESEND_API_KEY` ile doğrulanmış gönderici adresini `EMAIL_FROM` alanına ekleyin.

## Uygulama özellikleri ve kalan işler

- Değerlendirme yalnızca tamamlanan randevunun müşterisi tarafından bir kez yapılabilir; usta yorumu yayımlayabilir veya reddedebilir. Ortalama puan ve yayımlanan yorumlar vitrine yansır.
- Portfolyo yüklemeleri yalnızca JPG, PNG ve WebP kabul eder; görseller 5 MB sınırı, piksel sınırı ve sunucu tarafında WebP yeniden kodlamasından geçer. Usta en çok 40 görsel tutabilir.
- CSP'de `unsafe-inline` yalnızca mevcut sayfa içi CSS için kaldı. Bunu da kaldırmak için `<style>` bloklarını nonce ile veya dış CSS dosyalarıyla sunun; `style="..."` niteliklerini CSS sınıflarına taşıyın.
- Servis çalışanı yalnızca manifest ve ikonu önbelleğe alır. HTML, her yanıta özel CSP nonce'i yeniden kullanılmasın diye çevrimdışı saklanmaz.
- Yasal sayfalar gerçek işletmeci bilgileri, saklama süreleri ve hizmet sağlayıcı/ülke bilgileri girilene ve uzman incelemesinden geçene kadar taslaktır.

`public/app.py` eski Flask önizleme dosyası olarak tutuluyor; uygulamanın API ve ana çalıştırma yolu Node/Express'tir. Express üzerinden Python kaynak dosyasının indirilmesi kapalıdır.
