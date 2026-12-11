# KORAL Central Server — Linux + PostgreSQL

Bu beta bileşeni merkezi API, PostgreSQL kayıtları ve mTLS zorunlu HTTPS dinleyicisi sağlar.

## Gereksinimler

- Docker Engine ve Docker Compose eklentisi
- Sunucu sertifikası ve Agent istemci sertifikalarını imzalayan güvenilir kurum içi CA
- Sunucu ve Agent makinelerinde saat eşitlemesi

## Kurulum

1. `deploy/` klasöründe `.env.example` dosyasını `.env` olarak kopyalayın.
2. `POSTGRES_PASSWORD` ve en az 32 karakterlik rastgele `KORAL_SERVER_ADMIN_TOKEN` değerlerini ayarlayın. Gerçek sırları kaynak koduna eklemeyin.
3. `deploy/certs/` klasörünü oluşturun ve şu dosyaları güvenli biçimde yerleştirin:
   - `server.crt`: Sunucu sertifikası; SAN içinde Agent'ların kullanacağı DNS adı bulunmalı.
   - `server.key`: Sunucu özel anahtarı.
   - `agent-ca.crt`: Sunucunun Agent istemci sertifikalarını doğrulamak için kullandığı CA sertifika zinciri.
   - Agent makinelerine ayrıca sunucu sertifikasını doğrulayacak `server-ca.crt` CA sertifikasını güvenli biçimde kopyalayın. İki sertifika otoritesi aynı olabilir; ayrı CA kullanılıyorsa dosyaları karıştırmayın.
4. `docker compose --env-file deploy/.env -f deploy/docker-compose.yml up --build -d` komutuyla başlatın.
5. `https://SUNUCU_ADI:8443/health` adresini doğrulayın. mTLS zorunlu olduğundan Agent istemci sertifikası olmadan bağlantı kurulamaz.

## Agent kaydı

Agent makinesinde `.[enterprise]` kurulumu yapın. Agent'a ait istemci sertifikası, özel anahtar ve CA dosyası güvenli yoldan sağlanmalıdır. Yönetici bootstrap sırrını komut satırına yazmayın; ortam değişkeni olarak verin:

```sh
export KORAL_SERVER_ADMIN_TOKEN='...'
koral-agent enroll --server https://SUNUCU_ADI:8443 \
  --name HOST-01 --platform Linux \
  --ca /etc/koral/server-ca.crt \
  --client-cert /etc/koral/agent.crt \
  --client-key /etc/koral/agent.key
unset KORAL_SERVER_ADMIN_TOKEN
koral-agent heartbeat
koral-agent event --type health-check --severity info
```

Agent yalnızca dışarı doğru bağlantı açar. İlk beta API'si heartbeat ve olay iletimini destekler; henüz sürekli arka plan servisi, otomatik zamanlanmış yeniden deneme, kullanıcı oturumu/RBAC API'si veya sertifika otomatik yenilemesi sağlamaz. Beta.4 ile eklenen sınırlı çevrimdışı kuyruk ve manuel `koral-agent flush` komutu aşağıda açıklanmıştır.

## Güvenlik notları

- İnternet üzerinden doğrudan yayınlamadan önce ağ erişimini VPN/kurum ağı veya güvenlik duvarıyla sınırlandırın.
- `server.key`, Agent özel anahtarları, `.env` ve Agent `agent.json` dosyaları gizli tutulmalıdır.
- PostgreSQL portunu istemcilere açmayın; yalnızca merkezi servis erişsin.
- Bu sürümün denetim tablosu uygulama düzeyinde kayıt tutar; harici WORM/immutable log deposu veya kriptografik zincir henüz uygulanmamıştır.
- Admin bootstrap token'ı cihaz kaydı ve cihaz yönetimi içindir; tam kullanıcı/rol tabanlı merkezi oturum sistemi sonraki entegrasyon işidir.


## Agent çevrimdışı olay kuyruğu (beta.4)

Geçici bağlantı veya sunucu hatasında Agent olayı yerel `KORAL_HOME` altında sınırlı bir kuyruğa yazar (en fazla 1000 olay / 5 MiB). Kuyruk dosyası POSIX sistemlerde kullanıcıya özel izinle oluşturulur. Bağlantı geri geldiğinde:

```bash
koral-agent flush --max-events 100
```

Bu özellik bir servis yöneticisi, otomatik arka plan zamanlayıcısı veya sertifika yenileme mekanizması değildir. Cihaz token'ı ve kuyruk dosyasını koruyun.
