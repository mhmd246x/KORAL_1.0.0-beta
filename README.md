# KORAL — Savunma Odaklı Güvenlik ve Dijital İnceleme Platformu

**Sürüm:** `1.0.0-beta.4`  
**Geliştirici:** Muhammed Koç — Founder & Lead Developer  
**Proje imzası:** `KORAL — Developed by Muhammed Koç.`

KORAL; yerel öncelikli, salt okunur gözlem ve kontrollü denetim ilkeleriyle geliştirilmiş modüler bir savunma amaçlı güvenlik izleme ve dijital inceleme aracıdır. Sistem ve ağ envanterini gözlemlemeye, olayları kaydetmeye ve analiz etmeye, dosya bütünlüğü temel çizgileri oluşturmaya ve kontrollü cihaz yönetimi iş akışlarına yardımcı olur.

> **Sürüm notu:** Bu depo `1.0.0-beta.4` sürümünü içerir. Üretim sertifikasyonu, bağımsız güvenlik denetimi veya her ortamda doğrulanmış kurumsal kullanıma hazır olma iddiası taşımaz. Önce izole ve yetkili bir test ortamında değerlendirin.

## İçindekiler

- [Neler sunar?](#neler-sunar)
- [Nasıl çalışır?](#nasıl-çalışır)
- [Modüller](#modüller)
- [Gereksinimler](#gereksinimler)
- [Kurulum](#kurulum)
- [Hızlı başlangıç ve kullanım](#hızlı-başlangıç-ve-kullanım)
- [Merkezi sunucu ve Agent](#merkezi-sunucu-ve-agent)
- [Güvenlik tasarımı ve sınırlar](#güvenlik-tasarımı-ve-sınırlar)
- [Test durumu](#test-durumu)
- [Projenin katkısı](#projenin-katkısı)
- [Sürüm geçmişi](#sürüm-geçmişi)
- [Lisans ve sahiplik](#lisans-ve-sahiplik)

## Neler sunar?

- İşlem envanterini ve değişikliklerini salt okunur biçimde gözlemleme.
- Yerel ağ arayüzü ve adres envanterini görüntüleme.
- Güvenlik olaylarını SQLite üzerinde saklama ve açıklanabilir risk puanlaması.
- Dosyalar için SHA-256 temel çizgisi oluşturma ve daha sonra doğrulama.
- IOC (tehdit göstergesi) kayıtları ekleme ve eşleştirme.
- JSON ve HTML raporları üretme.
- Yerel kullanıcı rolleri, cihaz kayıtları, cihaz belirteci iptali ve denetim olayları.
- İsteğe bağlı merkezi API, PostgreSQL kayıt deposu ve dışarı doğru bağlantı açan Agent prototipi.

## Nasıl çalışır?

KORAL iki ilişkili fakat bu beta sürümünde ayrı tutulan çalışma alanına sahiptir:

### 1. Yerel KORAL uygulaması

1. `koral init` komutu yerel uygulama dizinini ve SQLite veritabanını hazırlar.
2. SENTINEL, sistemdeki işlem envanterini salt okunur olarak alır; izleme modu belirli aralıklarla gözlem üretir.
3. NETSCOPE, yerel ağ arayüzü ve desteklenen ortamlardaki arayüz adres/durum bilgilerini listeler.
4. Olaylar CORE katmanında saklanır. ANALYZER bu olayları kurallara dayalı, açıklanabilir risk puanlaması ve aynı kaynaktan gelen yakın zamanlı olayların deterministik korelasyonu ile değerlendirir.
5. FORENSIC dosyalar için SHA-256 temel çizgisi oluşturur ve doğrular. INTEL IOC kayıtlarını kontrol eder. REPORT JSON veya HTML çıktı üretir.
6. İsteğe bağlı yerel dashboard analiz özetini ve son olayları gösterir.

### 2. Merkezi Server ve Agent prototipi

1. Merkezi servis Linux üzerinde FastAPI tabanlı API ve PostgreSQL deposu kullanacak şekilde tasarlanmıştır.
2. Sunucu başlatıcısı HTTPS ve istemci sertifikası doğrulamasını (mTLS) zorunlu tutar.
3. Agent, yönetici bootstrap belirteciyle kaydedilir; sonrasında cihaz belirteciyle heartbeat ve olay gönderir.
4. Agent bağlantı kesintisi veya geçici sunucu hatasında sınırlı yerel olay kuyruğu kullanabilir. Bağlantı geri geldiğinde `koral-agent flush` ile kuyruk elle gönderilir.
5. Agent yalnızca merkeze doğru dış bağlantı başlatır; bu beta sürümünde arka plan servisi veya otomatik yeniden deneme zamanlayıcısı yoktur.

**Önemli:** Merkezi PostgreSQL deposu ile yerel SQLite deposu bu beta sürümünde otomatik olarak birleştirilmiş değildir. Yerel kullanıcı/rol sistemi merkezi API oturum ve RBAC sistemiyle entegre değildir.

## Modüller

| Modül | Görevi |
|---|---|
| **CORE** | SQLite, şema geçişleri, olay/IOC saklama, yapılandırma, yedekleme ve geri yükleme |
| **SENTINEL** | Salt okunur işlem envanteri ve sınırlı süreli/sürekli gözlem |
| **NETSCOPE** | Yerel ağ arayüzü, adres ve durum envanteri |
| **ANALYZER** | Açıklanabilir risk puanlaması ve deterministik olay korelasyonu; makine öğrenmesi değildir |
| **SHIELD temeli** | Eylem onayı talebi ve yönetici kararının kaydı; sistem eylemini otomatik uygulamaz |
| **ENTERPRISE** | PBKDF2 parola doğrulama, viewer/analyst/admin rolleri, yerel cihaz kayıtları, belirteç özeti/iptali ve denetim olayları |
| **FORENSIC** | SHA-256 dosya özeti, temel çizgi oluşturma ve doğrulama |
| **INTEL** | IOC ekleme ve eşleştirme |
| **REPORT** | JSON ve HTML rapor çıktısı |
| **DASHBOARD** | Yerel web paneli ve analiz özeti |
| **SERVER / AGENT** | İsteğe bağlı merkezi API, PostgreSQL kayıtları ve dışarı bağlantı başlatan Agent prototipi |

## Gereksinimler

- Python `3.10` veya üzeri.
- Temel yerel kullanım için ek Python bağımlılığı gerekmez.
- Ağ arayüzü adres bilgileri için Linux'ta `iproute2` (`ip` komutu) veya isteğe bağlı `psutil` paketi.
- Merkezi servis için Docker Engine, Docker Compose, PostgreSQL ve `enterprise` ek bağımlılıkları.
- Merkezi servis için uygun sunucu ve Agent istemci sertifikaları ile güvenilir CA yapılandırması.

## Kurulum

Depoyu klonlayıp proje dizinine geçin:

```bash
git clone <GITHUB_REPOSITORY_URL>
cd KORAL
python -m pip install .
```

Ağ eklentisi gerekiyorsa:

```bash
python -m pip install '.[network]'
```

Merkezi sunucu ve Agent komutları için:

```bash
python -m pip install '.[enterprise]'
```

Geliştirme/test bağımlılıkları için:

```bash
python -m pip install '.[test]'
```

## Hızlı başlangıç ve kullanım

Yerel veritabanını başlatın ve durum/modül kontrollerini çalıştırın:

```bash
koral init
koral status
koral modules
```

Salt okunur sistem ve ağ gözlemi:

```bash
koral sentinel processes
koral sentinel watch --interval 5 --duration 60
koral netscope interfaces
koral analyze
```

Bir olay ekleme ve rapor üretme:

```bash
koral event add --type health-check --severity info --source local --message "Sistem kontrolü tamamlandı"
koral analyze
koral report --format json --output koral-report.json
koral report --format html --output koral-report.html
```

Dosya bütünlüğü kontrolü:

```bash
koral forensic hash ./ornek-dosya
koral forensic baseline ./inceleme-klasoru --output koral-baseline.json
koral forensic verify ./inceleme-klasoru koral-baseline.json
```

Yerel dashboard varsayılan olarak yalnızca loopback adresinde açılır:

```bash
koral dashboard
```

Arayüz: `http://127.0.0.1:8765`  
Dashboard'ı bu sürümde ağ arayüzüne açmayın.

### Yerel Enterprise kullanıcı ve cihaz işlemleri

İlk kullanıcı oluşturulurken ilk yönetici bootstrap işlemi yapılabilir:

```bash
koral enterprise user-add --username admin01 --role admin
```

Daha sonra komutlar etkileşimli kullanıcı doğrulaması ister:

```bash
koral enterprise user-add --username analyst01 --role analyst
koral enterprise users
koral enterprise devices
koral enterprise device-enroll --name workstation-01 --platform Linux
koral enterprise audit --limit 100
```

Cihaz kayıt belirteci yalnızca oluşturulurken bir kez gösterilir; güvenli biçimde saklayın. Bu yerel cihaz kaydı, tek başına uzak cihaz telemetrisi veya merkezi çoklu bilgisayar yönetimi anlamına gelmez.

## Merkezi sunucu ve Agent

Merkezi bileşenler `deploy/` dizininde örnek Docker Compose yapılandırması ve ayrıntılı Türkçe dağıtım notlarıyla sunulur. Gerçek dağıtım öncesinde `deploy/README_TR.md` dosyasını baştan sona izleyin.

Genel kurulum akışı:

1. `deploy/.env.example` dosyasını `deploy/.env` olarak kopyalayın.
2. PostgreSQL parolasını ve en az 32 karakterlik rastgele `KORAL_SERVER_ADMIN_TOKEN` değerini belirleyin.
3. `deploy/certs/` altında sunucu sertifikası, sunucu özel anahtarı ve Agent istemci sertifikalarını doğrulayacak CA sertifikasını güvenli biçimde hazırlayın.
4. Agent tarafında sunucu sertifikasını doğrulayacak CA sertifikasını ve Agent istemci sertifikası/özel anahtarını güvenli biçimde sağlayın.
5. Docker Compose örneğini `deploy/README_TR.md` içindeki komutlarla başlatın.
6. Agent kaydı, heartbeat, olay iletimi ve manuel kuyruk boşaltma adımlarını aynı dağıtım belgesinden uygulayın.

Agent komutlarına örnek (sertifika dosyaları ve ortam değişkeni önceden güvenli biçimde hazırlanmış olmalıdır):

```bash
export KORAL_SERVER_ADMIN_TOKEN='UZUN_RASTGELE_YONETICI_BELIRTECI'
koral-agent enroll --server https://SUNUCU_ADI:8443 \
  --name HOST-01 --platform Linux \
  --ca /etc/koral/server-ca.crt \
  --client-cert /etc/koral/agent.crt \
  --client-key /etc/koral/agent.key
unset KORAL_SERVER_ADMIN_TOKEN

koral-agent heartbeat
koral-agent event --type health-check --severity info
koral-agent flush --max-events 100
```

Komutlardaki sunucu adı ve dosya yolları örnektir; kendi yetkili test ortamınıza göre ayarlayın. Gerçek sırları, özel anahtarları, sertifikaları veya `.env` dosyasını Git deposuna eklemeyin.

## Güvenlik tasarımı ve sınırlar

- SENTINEL işlem envanterini salt okunur gözlemler; süreç sonlandırmaz veya sisteme müdahale etmez.
- SHIELD onay akışı karar kaydı tutar; onaylanan eylemi otomatik yürütmez.
- Dashboard varsayılan olarak `127.0.0.1` üzerinde dinler ve bu sürümde loopback dışı bind isteğini reddeder.
- Merkezi API yönetici bootstrap belirteci ve cihaz belirteci kullanır; merkezi kullanıcı oturumu ve viewer/analyst/admin RBAC entegrasyonu henüz yoktur.
- Agent olay kuyruğu en fazla 1000 olay / 5 MiB ile sınırlıdır; manuel `flush` gerekir. Sürekli arka plan servisi, zamanlanmış yeniden deneme ve süreçler arası kuyruk kilidi bulunmaz.
- Sertifika oluşturma, yenileme ve iptal yaşam döngüsü otomatikleştirilmemiştir.
- Denetim olayları uygulama katmanında kaydedilir; veritabanı yöneticisine karşı değiştirilemez değildir. Harici WORM/append-only arşiv veya kriptografik log zinciri yoktur.
- Yerel SQLite ile merkezi PostgreSQL veri alanları ayrıdır.
- Merkezi servis gerçek bir PostgreSQL ve mTLS ortamında ayrıca doğrulanmalıdır.

## Test durumu

Beta.4 paketinin otomatik test raporunda:

- `23 passed` otomatik test.
- `python -m compileall -q koral tests` derleme kontrolü başarılı.
- Wheel paketi oluşturma ve izole kurulum kontrolü başarılı.
- `koral-server --help` ve `koral-agent --help` kontrolleri başarılı.

Aşağıdaki kontroller test ortamında gerçekleştirilmemiştir ve tamamlanmış gibi değerlendirilmemelidir:

- Canlı PostgreSQL entegrasyonu ve migration testi.
- Docker Compose ile gerçek dağıtım, yeniden başlatma, yedekleme ve geri yükleme.
- Gerçek TLS/mTLS el sıkışması; yanlış CA ve süresi dolmuş sertifika testleri.
- Sertifika yenileme/iptal yaşam döngüsü.
- Merkezi kullanıcı oturumu ve rol tabanlı API yetkilendirmesi.
- Çok makineli uçtan uca Agent testi, uzun süreli yük ve performans testi.
- Bağımsız güvenlik denetimi ve üretim sertifikasyonu.

Ayrıntılar: [`TEST_RESULTS.md`](TEST_RESULTS.md) ve [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md).

## Projenin katkısı

KORAL; modüler Python uygulaması, yerel veri saklama, sistem ve ağ envanteri, olay analizi, dijital inceleme, raporlama, kimlik doğrulama, API ve Agent mimarisi gibi alanları tek bir savunma odaklı projede bir araya getirir. Geliştirme süreci; yazılım mimarisi, test yazımı, dokümantasyon, sürümleme ve güvenli yapılandırma konularında uygulamalı deneyim sağlar.

## Sürüm geçmişi

- **1.0.0-beta.4:** Sınırlı ve izinleri kısıtlanmış Agent çevrimdışı olay kuyruğu, manuel `koral-agent flush`, HTTPS URL doğrulamasında sıkılaştırma ve beta.4 lisans güncellemesi.
- **1.0.0-beta.3:** PostgreSQL tabanlı merkezi API prototipi, cihaz kaydı/listeleme/iptal, heartbeat ve olay alımı, mTLS sunucu başlatıcısı, dışarı bağlantı açan Agent ve Docker Compose örneği.
- **1.0.0-beta.2:** Salt okunur SENTINEL izleme, ağ arayüzü envanteri, olay korelasyonu ve yerel Enterprise kullanıcı/cihaz/onay/denetim temelleri.
- **1.0.0-beta.1:** Yapılandırma ve veritabanı sertleştirmeleri, yedekleme/geri yükleme doğrulaması, dijital inceleme temel çizgisi ve ilk regresyon testleri.

Daha fazla ayrıntı: [`CHANGELOG.md`](CHANGELOG.md).

## Lisans ve sahiplik

Bu beta.4 dağıtımı, depodaki [`LICENSE`](LICENSE) dosyasında belirtilen özel lisans koşullarına tabidir. Üçüncü taraf bağımlılıkların kendi lisansları geçerliliğini korur. Önceki beta.3 dağıtımında bulunan MIT lisansı, beta.4 lisans bildirimiyle geriye dönük olarak değiştirilmez.

**Copyright © 2026 Muhammed Koç. All rights reserved.**  
**KORAL — Developed by Muhammed Koç.**

---

**Güvenli kullanım notu:** KORAL'ı yalnızca sahibi olduğunuz veya açıkça test etme yetkiniz bulunan sistemlerde kullanın. Bu yazılım bir güvenlik uzmanının, kurumsal süreçlerin veya bağımsız denetimin yerine geçmez.
