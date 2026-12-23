#!/usr/bin/env python3
# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Запуск сервиса выдачи лицензий ASB.

Примеры::

    python run.py                      # http://127.0.0.1:8080
    ASB_LS_PORT=9000 python run.py

В бою сервис ставится за обратный прокси с HTTPS (Caddy/nginx) — ЮKassa требует
публичный адрес для вебхука. Порт наружу открывать не нужно.
"""

from __future__ import annotations

import logging
import os

from license_server.app import create_app
from license_server.config import load_config

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("asb.license_server.run")


def main() -> int:
    """Поднять сервис и сообщить о проблемах конфигурации."""
    config = load_config()
    for problem in config.check():
        log.warning("Конфигурация: %s", problem)

    app = create_app(config)
    host = os.getenv("ASB_LS_HOST", DEFAULT_HOST).strip() or DEFAULT_HOST
    try:
        port = int(os.getenv("ASB_LS_PORT", str(DEFAULT_PORT)) or DEFAULT_PORT)
    except ValueError:
        port = DEFAULT_PORT
    log.info("Сервис лицензий ASB запущен на http://%s:%s", host, port)
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
