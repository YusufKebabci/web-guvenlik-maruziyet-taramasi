# Web Güvenlik Maruziyet Tarayıcısı

Bir web sitesinin **halka açık güvenlik duruşunu** analiz eden, Python/Tkinter tabanlı masaüstü uygulaması. Herhangi bir exploit veya yetkisiz erişim denemesi içermez — sadece herkese açık bilgiyi (HTTP başlıkları, DNS kayıtları, TLS sertifikası vb.) okuyup tek bir raporda birleştirir.

## Özellikler

Uygulama, taradığı siteyi 9 farklı sekmede analiz eder:

| Sekme | Ne yapar |
|---|---|
| **Özet** | Genel güvenlik başlığı skorunu ve bulguların kısa özetini gösterir |
| **Güvenlik Başlıkları** | HSTS, CSP, X-Frame-Options gibi 6 kritik HTTP güvenlik başlığının varlığını kontrol eder |
| **Bot Yönetimi Tespiti** | HTTP başlık/çerez imzalarından Cloudflare, DataDome gibi bot yönetim platformlarını tespit eder |
| **Teknoloji Tespiti** | Sunucu yazılımını, CMS'i ve (varsa) sürüm numarasını regex ile çıkarır |
| **CVE Eşleştirmesi** | Tespit edilen teknoloji + sürümle NVD (National Vulnerability Database) üzerinde anahtar kelime sorgusu yapar |
| **E-posta Güvenliği** | Domain'in SPF ve DMARC DNS kayıtlarını sorgular |
| **Port Taraması** | Yaygın 9 portta pasif TCP bağlantı testi yapar |
| **TLS Sertifikası** | Sertifika veren kurumu ve son geçerlilik tarihini okur |
| **Taranan Sayfalar / Log** | Tarama sürecinin ayrıntılı kaydı |

Sonuçlar tek tıkla **PDF** veya **JSON** olarak dışa aktarılabilir.

## Gereksinimler

```bash
pip install requests dnspython fpdf2
```

`dnspython` ve `fpdf2` isteğe bağlıdır — kurulu değilse ilgili özellikler (E-posta Güvenliği, PDF çıktısı) devre dışı kalır, uygulamanın geri kalanı sorunsuz çalışır.

## Kullanım

```bash
python uygulama.py
```

Açılan pencerede hedef domain/URL'i girip **Taramayı Başlat**'a basmanız yeterli.

## Nasıl Çalışır (Kısa Teknik Özet)

- **Veri toplama:** `requests` ile sayfalar indirilir, HTTP başlıkları ve çerezler toplanır — robots.txt kontrolü (isteğe bağlı) `urllib.robotparser` ile yapılır.
- **Analiz katmanları:** Bazı analizler (Güvenlik Başlıkları, Bot Yönetimi, Teknoloji Tespiti) sadece toplanan veriyi yeniden yorumlar; bazıları (CVE, E-posta, Port, TLS) kendi ayrı bağlantısını (HTTP/DNS/TCP/TLS) açar.
- Detaylı algoritma ve mimari açıklaması için proje dokümantasyonuna bakılabilir.