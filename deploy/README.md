# Развёртывание сервиса выдачи лицензий ASB

ЮKassa присылает вебхуки только на публичный HTTPS-адрес, поэтому сервис ставится
за обратный прокси. Сам сервис слушает `127.0.0.1:8080` — наружу открывать его не нужно.

## Вариант 1: systemd на своём сервере

Файл `/etc/systemd/system/asb-license.service`:

```ini
[Unit]
Description=ASB license server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=asb
WorkingDirectory=/opt/asb-license
EnvironmentFile=/opt/asb-license/.env
ExecStart=/opt/asb-license/.venv/bin/python run.py
Restart=always
RestartSec=5
# Сервис держит приватный мастер-ключ лицензий — ограничиваем доступ к процессу
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/asb-license

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd -r -s /usr/sbin/nologin asb
sudo mkdir -p /opt/asb-license && sudo chown asb: /opt/asb-license
# залить код, создать .venv, заполнить .env (права 600, владелец asb)
sudo systemctl daemon-reload && sudo systemctl enable --now asb-license
```

## Вариант 2: Docker

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV ASB_LS_DB=/data/orders.db ASB_LS_HOST=0.0.0.0
VOLUME /data
EXPOSE 8080
CMD ["python", "run.py"]
```

Каталог `/data` — это база заказов и ключей. Его обязательно бэкапить.

## Caddy (HTTPS и проксирование)

```
aetherst.ru {
    handle /license/* {
        uri strip_prefix /license
        reverse_proxy 127.0.0.1:8080
    }
    handle /asb/* {
        root * /var/www/aetherst
        file_server
    }
}
```

Caddy сам получит сертификат Let's Encrypt. Вебхук в ЮKassa тогда:
`https://aetherst.ru/license/webhook/yookassa`.

nginx-эквивалент:

```nginx
location /license/ {
    proxy_pass http://127.0.0.1:8080/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

## Бэкап базы

```bash
# Ежедневный бэкап без остановки сервиса (SQLite умеет hot backup)
sqlite3 /opt/asb-license/orders.db ".backup '/var/backups/asb-license-$(date +%F).db'"
```

Храните копии приватного мастер-ключа лицензий и базы `orders.db` **в разных местах**:
без ключа нельзя выпустить новые ключи, без базы — понять, кому какой ключ выдан.

## Чек-лист перед первым клиентом

- [ ] `curl https://<домен>/license/api/health` → `"yookassa": true`, `"mail": true`
- [ ] вебхук в ЮKassa указан и включён на `payment.succeeded`
- [ ] тестовая оплата прошла, ключ пришёл письмом и активировался в ASB
- [ ] `ADMIN_TOKEN` длинный и случайный, вход в `/admin` проверен
- [ ] `ASB_LS_TRUST_WEBHOOK` **выключен** (иначе оплата не перепроверяется в ЮKassa)
- [ ] у клиента в `.env` указан тот же `key_id`, что у сервиса (`ASB_LICENSE_KEY_ID`)
- [ ] бэкап базы и приватного ключа настроен
