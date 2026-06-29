Bu proje, Python'ın `socket` ve `threading` kütüphaneleri kullanılarak geliştirilmiş, çok iş parçacıklı (multi-threaded), siber güvenlik odaklı bir TCP Port Tarayıcı ve Risk Analiz aracıdır.

## 🚀 Özellikler
- **Çok İş Parçacıklı Mimari:** `threading` yapısı sayesinde yüzlerce port saniyeler içinde eşzamanlı olarak taranır.
- **Dinamik Banner Grabbing:** Açık portlardaki servislerin versiyon ve banner bilgileri otomatik olarak yakalanır.
- **Siber Güvenlik Risk Analizi:** Açık bulunan portlar siber güvenlik kritiklik seviyelerine (Kritik, Yüksek, Orta, Düşük) göre sınıflandırılır ve risk notları eklenir.
- **ANSI Terminal Renklendirme:** Bulgular terminal üzerinde renk kodlarıyla (Yeşil/Sarı/Kırmızı) görselleştirilir.
- **Kurumsal Raporlama:** Tarama sonuçları entegrasyona uygun biçimde `JSON` formatında dışa aktarılabilir.

## 🛠️ Kurulum ve Çalıştırma

Proje modern Python paket yöneticisi `uv` ile optimize edilmiştir.