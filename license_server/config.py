# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Конфигурация сервиса выдачи лицензий ASB.

Все секреты приходят из окружения. Приватный мастер-ключ лицензий существует
только здесь и никогда не попадает в репозиторий, логи или ответы API.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DB_NAME = "orders.db"


def _env(name: str, default: str = "") -> str:
    """Прочитать переменную окружения, обрезав пробелы."""
    return os.getenv(name, default).strip()


def _env_int(name: str, default: int) -> int:
    """Прочитать целочисленную переменную окружения с запасным значением."""
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass
class Config:
    """Настройки сервиса."""

    #: Приватный мастер-ключ Ed25519 (PEM PKCS8, hex или base64). Обязателен.
    license_private_key: str = ""
    #: Идентификатор ключа, который ASB ищет в ``ASB_LICENSE_PUBKEYS``.
    license_key_id: int = 1
    #: С какого serial начинать нумерацию выпущенных ключей.
    license_serial_start: int = 1000

    # ЮKassa
    yookassa_shop_id: str = ""
    yookassa_secret_key: str = ""
    #: Куда ЮKassa вернёт покупателя после оплаты.
    return_url: str = ""

    # SMTP (необязательно: без него ключ показывается оператору в админке)
    smtp_host: str = ""
    smtp_port: int = 465
    smtp_user: str = ""
    smtp_password: str = ""
    mail_from: str = ""
    #: Копия письма с ключом — чтобы переслать вручную, если клиент не получил.
    mail_bcc: str = ""

    # Поддержка
    support_email: str = ""
    support_telegram: str = ""

    # Админка
    admin_token: str = ""
    #: Доверять вебхуку без перепроверки платежа в API ЮKassa (только для тестов).
    trust_webhook: bool = False

    db_path: Path = field(default_factory=lambda: Path(DEFAULT_DB_NAME))

    @property
    def yookassa_ready(self) -> bool:
        """Заданы ли оба секрета ЮKassa."""
        return bool(self.yookassa_shop_id and self.yookassa_secret_key)

    @property
    def mail_ready(self) -> bool:
        """Можно ли отправлять письма."""
        return bool(self.smtp_host and self.mail_from)

    def check(self) -> list[str]:
        """Вернуть список проблем конфигурации (пустой список — всё в порядке)."""
        problems: list[str] = []
        if not self.license_private_key:
            problems.append("ASB_LICENSE_PRIVATE_KEY не задан — выпуск ключей невозможен.")
        if not self.yookassa_ready:
            problems.append("YOOKASSA_SHOP_ID/YOOKASSA_SECRET_KEY не заданы — оплата недоступна.")
        if not self.admin_token:
            problems.append("ADMIN_TOKEN не задан — админка отключена.")
        if not self.mail_ready:
            problems.append("SMTP не настроен — ключ не будет отправлен письмом автоматически.")
        return problems


def load_config(env: dict[str, str] | None = None) -> Config:
    """Собрать конфигурацию из окружения (или из переданного словаря — для тестов)."""
    if env is not None:
        # Тестовый режим: читаем только переданные значения.
        def get(name: str, default: str = "") -> str:
            return str(env.get(name, default)).strip()
    else:
        get = _env

    def get_int(name: str, default: int) -> int:
        raw = get(name)
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError:
            return default

    db_raw = get("ASB_LS_DB", DEFAULT_DB_NAME)
    return Config(
        license_private_key=get("ASB_LICENSE_PRIVATE_KEY"),
        license_key_id=get_int("ASB_LICENSE_KEY_ID", 1),
        license_serial_start=get_int("ASB_LICENSE_SERIAL_START", 1000),
        yookassa_shop_id=get("YOOKASSA_SHOP_ID"),
        yookassa_secret_key=get("YOOKASSA_SECRET_KEY"),
        return_url=get("ASB_LS_RETURN_URL"),
        smtp_host=get("ASB_LS_SMTP_HOST"),
        smtp_port=get_int("ASB_LS_SMTP_PORT", 465),
        smtp_user=get("ASB_LS_SMTP_USER"),
        smtp_password=get("ASB_LS_SMTP_PASSWORD"),
        mail_from=get("ASB_LS_MAIL_FROM"),
        mail_bcc=get("ASB_LS_MAIL_BCC"),
        support_email=get("ASB_LS_SUPPORT_EMAIL"),
        support_telegram=get("ASB_LS_SUPPORT_TELEGRAM"),
        admin_token=get("ASB_LS_ADMIN_TOKEN"),
        trust_webhook=get("ASB_LS_TRUST_WEBHOOK", "").lower() in {"1", "true", "yes"},
        db_path=Path(db_raw),
    )
