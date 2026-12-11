# KORAL 1.0.0-beta.4

**Savunma Odaklı Güvenlik ve Dijital İnceleme Platformu**  
Geliştiren: **Muhammed Koç — Founder & Lead Developer**

KORAL; yerel öncelikli, salt okunur gözlem ve kontrollü denetim ilkeleriyle geliştirilen savunma odaklı bir araçtır. Bu sürüm, 1.0.0-beta.1 üzerine sürekli gözlem, ağ arayüzü envanteri, deterministik olay korelasyonu ve yerel Enterprise yönetim temelleri ekler. **Üretim/kurumsal sertifikasyonu veya bağımsız güvenlik denetimi iddiası taşımaz.**

## Modüller

- **CORE:** SQLite, eklemeli şema geçişleri, olay/IOC saklama, yapılandırma ve güvenli yedekleme/geri yükleme.
- **SENTINEL:** Süre sınırlı veya durdurulana kadar çalışan salt okunur işlem envanteri gözlemi. Otomatik sonlandırma/müdahale yapmaz.
- **NETSCOPE:** Yerel arayüz adları ve desteklenen sistemlerde arayüz başına adres/durum envanteri. Linux'ta `iproute2`, diğer sistemlerde isteğe bağlı `psutil` kullanır.
- **ANALYZER:** Açıklanabilir risk puanlama ve aynı kaynaktaki yakın zamanlı olaylar için deterministik korelasyon. Makine öğrenmesi değildir.
- **SHIELD temeli:** Onay talebi oluşturma ve admin tarafından onaylama/reddetme kaydı. Onaylanan eylemi otomatik uygulamaz.
- **ENTERPRISE temeli:** PBKDF2 parola doğrulama, viewer/analyst/admin rolleri, yerel cihaz kayıtları, cihaz token özeti, iptal ve denetim olayları.
- **FORENSIC / INTEL / REPORT:** SHA-256 temel çizgisi, IOC eşleştirme, JSON/HTML raporlama.
- **DASHBOARD:** Mevcut yerel panel.

## Kurulum

Python 3.10+ gerekir.

```bash
python -m pip install .
koral init
koral status
koral modules
```

Arayüz başına adres bilgisinin desteklenmesi için:

```bash
# Linux: iproute2 (ip komutu)
# Windows/macOS veya diğer ortamlarda isteğe bağlı:
python -m pip install '.[network]'
```

## Kullanım örnekleri

```bash
koral sentinel processes
koral sentinel watch --interval 5 --duration 60
koral netscope interfaces
koral analyze
```

İlk Enterprise yöneticisini oluşturma (yalnızca ilk kullanıcı bootstrap olabilir):

```bash
koral enterprise user-add --username admin01 --role admin
```

Sonraki kullanıcı/cihaz/denetim komutları etkileşimli kimlik doğrulaması ister:

```bash
koral enterprise user-add --username analyst01 --role analyst
koral enterprise devices
koral enterprise device-enroll --name workstation-01 --platform Linux
koral enterprise audit --limit 100
```

Cihaz kayıt token'ı yalnızca bir kez gösterilir; güvenli biçimde saklanmalıdır.

## Önemli kurumsal sınırlar

Bu beta sürümünde cihaz kayıtları yerel veritabanında tutulur. **Uzak ajan, TLS/mTLS iletişim servisi, cihazdan merkeze gerçek telemetri aktarımı, yüksek erişilebilirlik, dağıtık merkezi yönetim ve kurumsal SSO henüz uygulanmış değildir.** Token kaydı tek başına çoklu bilgisayar yönetimi anlamına gelmez.

Denetim kayıtları uygulama üzerinden eklemeli tutulur; aynı makinede veritabanına yönetici erişimi olan bir kişi kayıtları değiştirebilir. Harici/WORM log arşivi veya kriptografik zincirleme henüz yoktur. Bu nedenle kayıtlar kurcalamaya dayanıklı (tamper-proof) kabul edilmemelidir.

Dashboard varsayılan olarak loopback ile sınırlandırılmıştır. Ağ üzerinden açmayın. SHIELD onayı yalnızca karar kaydıdır; onaylanan sistem değişikliğini KORAL uygulamaz. SENTINEL salt okunur çalışır.

## Testler

```bash
python -m unittest discover -s tests -v
```

Testlerin geçmesi yalnızca mevcut test ortamındaki davranışları doğrular. Gerçek Windows, Android/Termux ve farklı Linux dağıtımlarında test; uzun süreli izleme, performans, güvenlik incelemesi, TLS dağıtımı ve gerçek uzak cihaz testi ayrıca yapılmalıdır.

## Lisans ve sahiplik

Bu beta.4 dağıtımı, `LICENSE` dosyasındaki özel lisans koşullarıyla sunulur.

**Copyright © 2026 Muhammed Koç. All rights reserved.**
**KORAL — Developed by Muhammed Koç.**

Bu sahiplik bildirimi, üçüncü taraf bağımlılıkların veya üçüncü taraf katkılarının haklarını devralmaz. Önceki beta.3 dağıtımında MIT lisansı bulunuyordu; önceki MIT dağıtımının koşulları geriye dönük olarak bu dosyayla değiştirilemez. Bu özel lisans beta.4 dağıtımına uygulanır.

## Merkezi Enterprise Server (beta.4)

Linux sunucu + PostgreSQL + mTLS zorunlu HTTPS API bileşenleri için `.[enterprise]` ek bağımlılıklarını kurun. Dağıtım örneği ve sertifika gereksinimleri `deploy/README_TR.md` içindedir. Bu merkezi servis, mevcut yerel SQLite veritabanını değiştirmez; iki veri alanı bu beta sürümünde ayrıdır.

```bash
python -m pip install '.[enterprise]'
# Sertifika dosyaları ve KORAL_DATABASE_URL / KORAL_SERVER_ADMIN_TOKEN ortam değişkenleri hazır olmalı.
koral-server --host 0.0.0.0 --port 8443 \\
  --cert /etc/koral/server.crt --key /etc/koral/server.key \\
  --client-ca /etc/koral/agent-ca.crt
```

Agent komutları ve mTLS istemci sertifikası kurulumu için `deploy/README_TR.md` dosyasına bakın. Bu sürüm ilk merkezi bağlantı prototipidir: kullanıcı/rol API entegrasyonu, otomatik servis yaşam döngüsü, sertifika yenileme/iptal yönetimi ve değiştirilemez harici log deposu henüz tamamlanmamıştır. Agent geçici ağ/5xx hatalarında en fazla 1000 olayı yerel kuyrukta tutabilir; `koral-agent flush` ile tekrar gönderir. Bu kuyruk kalıcı servis/daemon veya tam bir yeniden deneme zamanlayıcısı değildir.
