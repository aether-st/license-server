# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Выпуск офлайн-лицензионных токенов ASB (Ed25519).

Модуль обязан байт-в-байт совпадать по формату с ``asb.licensing.tokens`` из
самого приложения ASB, иначе выпущенный ключ не активируется на компьютере
клиента. Формат зафиксирован тестом ``tests/test_token_compat.py``, который
проверяет наши токены настоящим верификатором ASB.

Формат токена::

    ASB1-<Base32(payload + signature) без padding, группы по 5 символов через дефис>

* ``payload`` — 19 байт big-endian: ``version:u8``, ``plan:u8``, ``key_id:u8``,
  ``expires:u32`` (unix-секунды), ``machine_hash:8`` байт, ``serial:u32``;
* ``signature`` — 64 байта Ed25519 над сырыми 19 байтами payload (не над строкой);
* ``machine_hash == b"\\x00" * 8`` означает «ключ не привязан к компьютеру».

Привязка к компьютеру считается от **короткого кода** (``XXXX-XXXX-XXXX-XXXX``),
который клиент видит на экране активации ASB. Тот же алгоритм реализован в
``asb.licensing.machine.binding_for_code``; полный отпечаток машины серверу
никогда не передаётся.
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

UTC = timezone(timedelta(0))

TOKEN_PREFIX = "ASB1"
TOKEN_VERSION = 1
PAYLOAD_LENGTH = 19
SIGNATURE_LENGTH = 64
TOKEN_BODY_LENGTH = PAYLOAD_LENGTH + SIGNATURE_LENGTH
MACHINE_HASH_LENGTH = 8
GROUP_SIZE = 5
UNBOUND_MACHINE_HASH = b"\x00" * 8
BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
BINDING_NAMESPACE = b"ASB-BIND-V1|"

_U32_MAX = 0xFFFFFFFF
_SECONDS_PER_DAY = 86400
_STRIP_RE = re.compile(r"[\s\-_=]+")
_HEX_KEY_RE = re.compile(r"[0-9a-fA-F]{64}")
MACHINE_CODE_RE = re.compile(r"^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$")
MACHINE_CODE_BARE_RE = re.compile(r"^[A-Z2-7]{16}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{64}$")

PLAN_DAYS: dict[int, int] = {1: 30, 3: 90, 6: 180, 12: 365}
PLAN_NAMES: dict[int, str] = {1: "1 месяц", 3: "3 месяца", 6: "6 месяцев", 12: "1 год"}

#: Тарифы витрины: код плана -> (название, цена в рублях, дней).
TARIFFS: dict[str, tuple[str, int, int]] = {
    "month": ("1 месяц", 499, 30),
    "3month": ("3 месяца", 1299, 90),
    "6month": ("6 месяцев", 2399, 180),
    "year": ("1 год", 4499, 365),
}


class LicenseError(Exception):
    """Ошибка лицензирования: некорректный токен, ключ, срок или привязка."""


def binding_for_code(code: str) -> bytes:
    """Привести короткий код компьютера к 8 байтам привязки.

    Алгоритм обязан совпадать с приложением ASB (``asb.licensing.machine``):
    ``SHA256(namespace + код_без_разделителей)``, первые 8 байт. Секретности
    здесь не нужно — подделать лицензию нельзя без подписи Ed25519.
    """
    normalized = "".join(char for char in (code or "").upper() if char.isalnum())
    return sha256(BINDING_NAMESPACE + normalized.encode("utf-8")).digest()[:MACHINE_HASH_LENGTH]


def normalize_machine_code(code: str) -> str:
    """Проверить и вернуть код компьютера без дефисов (``XXXX-XXXX-XXXX-XXXX``).

    Буква ``I`` запрещена: в Base32 из стандартного алфавита она не встречается,
    и код вида ``IIII-IIII-IIII-IIII`` — это не код компьютера, а опечатка или
    подделка (в ASB такой код тоже не появится).
    """
    if not isinstance(code, str):
        raise LicenseError("Код компьютера должен быть строкой.")
    value = code.strip().upper()
    if MACHINE_CODE_BARE_RE.fullmatch(value):
        value = "-".join(value[index:index + 4] for index in range(0, 16, 4))
    if not MACHINE_CODE_RE.fullmatch(value):
        raise LicenseError(
            "Код компьютера должен выглядеть как XXXX-XXXX-XXXX-XXXX. "
            "Скопируйте его с экрана активации ASB."
        )
    normalized = value.replace("-", "")
    if "I" in normalized:
        raise LicenseError("В коде компьютера не может быть буквы I — скопируйте код заново.")
    return normalized


def format_machine_code(code: str) -> str:
    """Вернуть код компьютера в каноническом виде с дефисами."""
    value = normalize_machine_code(code)
    return "-".join(value[index:index + 4] for index in range(0, 16, 4))


def code_from_fingerprint(fingerprint: str) -> str:
    """Собрать короткий код компьютера из полного 64-символьного отпечатка."""
    value = (fingerprint or "").strip().lower()
    if not FINGERPRINT_RE.fullmatch(value):
        raise LicenseError("Отпечаток должен состоять из 64 hex-символов.")
    encoded = base64.b32encode(bytes.fromhex(value)).decode("ascii").rstrip("=")
    return "-".join(encoded[index:index + 4] for index in range(0, 16, 4))


@dataclass(frozen=True)
class IssuedLicense:
    """Результат выпуска ключа."""

    token: str
    plan: int
    plan_name: str
    days: int
    key_id: int
    serial: int
    machine_code: str | None
    expires: int

    @property
    def expires_at(self) -> datetime:
        """Момент окончания действия в UTC."""
        return datetime.fromtimestamp(self.expires, tz=UTC)


@dataclass(frozen=True)
class License:
    """Разобранное содержимое лицензионного токена."""

    version: int
    plan: int
    key_id: int
    expires: int
    machine_hash: bytes
    serial: int

    @property
    def expires_at(self) -> datetime:
        """Момент окончания действия в UTC."""
        return datetime.fromtimestamp(self.expires, tz=UTC)

    @property
    def plan_name(self) -> str:
        """Русское название тарифа."""
        return PLAN_NAMES.get(self.plan, f"неизвестный план ({self.plan})")

    @property
    def bound_to_machine(self) -> bool:
        """Привязан ли ключ к конкретному компьютеру."""
        return self.machine_hash != UNBOUND_MACHINE_HASH

    def is_expired(self, now: datetime | None = None) -> bool:
        """Истёк ли срок действия на момент ``now`` (по умолчанию сейчас)."""
        moment = now or datetime.now(UTC)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.astimezone(UTC).timestamp() >= self.expires

    def matches_machine(self, machine_hash: bytes | None) -> bool:
        """Подходит ли ключ компьютеру с указанной привязкой."""
        if not self.bound_to_machine:
            return True
        if machine_hash is None:
            return False
        return bytes(machine_hash) == self.machine_hash


def plan_code(value: int | str) -> int:
    """Привести код или название тарифа к коду плана."""
    if isinstance(value, bool):
        raise LicenseError("Тариф должен быть кодом или названием, а не флагом.")
    if isinstance(value, int):
        if value not in PLAN_DAYS:
            raise LicenseError(f"Неизвестный код тарифа: {value}. Доступны: {sorted(PLAN_DAYS)}.")
        return value
    if not isinstance(value, str):
        raise LicenseError("Тариф должен быть строкой или числом.")
    key = value.strip().lower()
    if key in TARIFFS:
        return _TARIFF_PLAN[key]
    for code, (_name, _price, _days) in TARIFFS.items():
        if key == code:
            return _TARIFF_PLAN[code]
    if key.isdigit() and int(key) in PLAN_DAYS:
        return int(key)
    for code, name in PLAN_NAMES.items():
        if key == name.lower():
            return code
    raise LicenseError(f"Неизвестный тариф: {value!r}. Доступны: {', '.join(sorted(TARIFFS))}.")


_TARIFF_PLAN: dict[str, int] = {"month": 1, "3month": 3, "6month": 6, "year": 12}


def tariff_price(tariff: str) -> int:
    """Цена тарифа в рублях."""
    if tariff not in TARIFFS:
        raise LicenseError(f"Неизвестный тариф: {tariff!r}.")
    return TARIFFS[tariff][1]


def tariff_days(tariff: str) -> int:
    """Срок действия тарифа в днях."""
    if tariff not in TARIFFS:
        raise LicenseError(f"Неизвестный тариф: {tariff!r}.")
    return TARIFFS[tariff][2]


def issue_token(
    private_key: str | bytes,
    *,
    plan: int | str,
    days: int | None = None,
    key_id: int = 1,
    machine_hash: bytes = UNBOUND_MACHINE_HASH,
    serial: int = 1,
    now: datetime | None = None,
) -> str:
    """Выпустить лицензионный токен, подписанный Ed25519."""
    plan_value = plan_code(plan)
    effective_days = PLAN_DAYS[plan_value] if days is None else days
    if not isinstance(effective_days, int) or isinstance(effective_days, bool):
        raise LicenseError("Срок действия (days) должен быть целым числом.")
    if not 0 <= int(key_id) <= 0xFF:
        raise LicenseError("key_id должен находиться в диапазоне 0..255.")
    if not 0 <= int(serial) <= _U32_MAX:
        raise LicenseError("serial должен находиться в диапазоне 0..4294967295.")
    machine_bytes = _coerce_machine_hash(machine_hash)
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    expires = int(moment.astimezone(UTC).timestamp()) + effective_days * _SECONDS_PER_DAY
    if expires < 0:
        raise LicenseError("Итоговый срок действия оказался в прошлом: проверьте days.")
    if expires > _U32_MAX:
        expires = _U32_MAX
    payload = struct.pack(
        ">BBBI8sI",
        TOKEN_VERSION,
        int(plan_value),
        int(key_id),
        int(expires),
        machine_bytes,
        int(serial),
    )
    signature = _load_private_key(private_key).sign(payload)
    body = base64.b32encode(payload + signature).decode("ascii").rstrip("=")
    grouped = "-".join(body[index:index + GROUP_SIZE] for index in range(0, len(body), GROUP_SIZE))
    return f"{TOKEN_PREFIX}-{grouped}"


def issue_license(
    private_key: str | bytes,
    *,
    plan: str,
    machine_code: str,
    serial: int,
    key_id: int = 1,
    now: datetime | None = None,
) -> IssuedLicense:
    """Выпустить ключ под тариф и код компьютера, вернув разобранный результат."""
    plan_value = plan_code(plan)
    days = tariff_days(plan) if plan in TARIFFS else PLAN_DAYS[plan_value]
    normalized = normalize_machine_code(machine_code)
    token = issue_token(
        private_key,
        plan=plan_value,
        days=days,
        key_id=key_id,
        machine_hash=binding_for_code(normalized),
        serial=serial,
        now=now,
    )
    license_obj = parse_token(token)
    return IssuedLicense(
        token=token,
        plan=plan_value,
        plan_name=PLAN_NAMES[plan_value],
        days=days,
        key_id=key_id,
        serial=serial,
        machine_code=format_machine_code(normalized),
        expires=license_obj.expires,
    )


def issue_unbound_license(
    private_key: str | bytes,
    *,
    plan: str,
    serial: int,
    key_id: int = 1,
    now: datetime | None = None,
) -> IssuedLicense:
    """Выпустить ключ без привязки к компьютеру (для активаций «вручную»)."""
    plan_value = plan_code(plan)
    days = tariff_days(plan) if plan in TARIFFS else PLAN_DAYS[plan_value]
    token = issue_token(
        private_key, plan=plan_value, days=days, key_id=key_id, serial=serial, now=now
    )
    license_obj = parse_token(token)
    return IssuedLicense(
        token=token,
        plan=plan_value,
        plan_name=PLAN_NAMES[plan_value],
        days=days,
        key_id=key_id,
        serial=serial,
        machine_code=None,
        expires=license_obj.expires,
    )


def verify_token(
    token: str,
    public_keys: dict[int, str | bytes],
    *,
    machine_hash: bytes | None = None,
    now: datetime | None = None,
) -> License:
    """Проверить токен и вернуть разобранную лицензию."""
    if not isinstance(public_keys, dict) or not public_keys:
        raise LicenseError("Не задан ни один публичный ключ для проверки.")
    raw = _token_to_bytes(token)
    payload = raw[:PAYLOAD_LENGTH]
    signature = raw[PAYLOAD_LENGTH:]
    license_obj = _parse_payload(payload)
    if license_obj.key_id not in public_keys:
        raise LicenseError(f"Неизвестный идентификатор ключа: {license_obj.key_id}.")
    public_key = _load_public_key(public_keys[license_obj.key_id])
    try:
        public_key.verify(signature, payload)
    except InvalidSignature as exc:
        raise LicenseError("Подпись токена недействительна.") from exc
    if license_obj.is_expired(now):
        raise LicenseError(f"Срок действия ключа истёк {license_obj.expires_at.isoformat()}.")
    if license_obj.bound_to_machine:
        if machine_hash is None:
            raise LicenseError("Ключ привязан к компьютеру: нужен machine_hash.")
        if not license_obj.matches_machine(machine_hash):
            raise LicenseError("Ключ привязан к другому компьютеру.")
    return license_obj


def parse_token(token: str) -> License:
    """Разобрать токен без проверки подписи (структурная валидация)."""
    raw = _token_to_bytes(token)
    return _parse_payload(raw[:PAYLOAD_LENGTH])


def normalize_token(token: str) -> str:
    """Вернуть канонический вид токена (проверка алфавита, длины и группировки)."""
    cleaned = _clean_base32_body(token)
    grouped = "-".join(cleaned[index:index + GROUP_SIZE] for index in range(0, len(cleaned), GROUP_SIZE))
    return f"{TOKEN_PREFIX}-{grouped}"


def public_key_hex(private_key: str | bytes) -> str:
    """Публичный ключ (hex) для пары — удобно для ``ASB_LICENSE_PUBKEYS``."""
    return _load_private_key(private_key).public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()


def generate_private_key_pem() -> str:
    """Сгенерировать новую мастер-пару и вернуть приватный ключ в PEM (PKCS8)."""
    key = Ed25519PrivateKey.generate()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _parse_payload(payload: bytes) -> License:
    """Разобрать 19 байт payload и проверить версию и код плана."""
    version, plan, key_id, expires, machine_hash, serial = struct.unpack(">BBBI8sI", payload)
    if version != TOKEN_VERSION:
        raise LicenseError(f"Неподдерживаемая версия токена: {version}.")
    if plan not in PLAN_DAYS:
        raise LicenseError(f"Неизвестный код плана в токене: {plan}.")
    return License(
        version=version,
        plan=plan,
        key_id=key_id,
        expires=expires,
        machine_hash=machine_hash,
        serial=serial,
    )


def _clean_base32_body(token: str) -> str:
    """Проверить токен и вернуть его Base32-тело без префикса, дефисов и padding."""
    if not isinstance(token, str):
        raise LicenseError("Токен должен быть строкой.")
    if not token.strip():
        raise LicenseError("Пустой токен.")
    cleaned = _STRIP_RE.sub("", token).upper()
    cleaned = cleaned.removeprefix(TOKEN_PREFIX)
    if not cleaned:
        raise LicenseError("Токен не содержит данных.")
    invalid = "".join(sorted({symbol for symbol in cleaned if symbol not in BASE32_ALPHABET}))
    if invalid:
        raise LicenseError(f"Недопустимые символы в токене: {invalid}.")
    raw = _decode_base32(cleaned)
    if len(raw) != TOKEN_BODY_LENGTH:
        raise LicenseError(f"Неверная длина токена: {len(raw)} байт вместо {TOKEN_BODY_LENGTH}.")
    return cleaned


def _decode_base32(body: str) -> bytes:
    """Декодировать Base32-тело, восстановив padding."""
    try:
        return base64.b32decode(body + "=" * ((-len(body)) % 8))
    except (binascii.Error, ValueError) as exc:
        raise LicenseError("Токен повреждён: не удалось декодировать Base32.") from exc


def _token_to_bytes(token: str) -> bytes:
    """Вернуть сырые байты токена (payload + signature)."""
    return _decode_base32(_clean_base32_body(token))


def _coerce_machine_hash(value: bytes | str | None) -> bytes:
    """Привести привязку к ровно 8 байтам."""
    if value is None:
        return UNBOUND_MACHINE_HASH
    if isinstance(value, str):
        try:
            value = bytes.fromhex(value.strip())
        except ValueError as exc:
            raise LicenseError("machine_hash: ожидается 8 байт или 16 hex-символов.") from exc
    if not isinstance(value, (bytes, bytearray)) or len(value) != 8:
        raise LicenseError("machine_hash должен состоять ровно из 8 байт.")
    return bytes(value)


def _looks_like_pem(value: str | bytes) -> bool:
    """Похоже ли значение на PEM-текст."""
    if isinstance(value, (bytes, bytearray)):
        return b"BEGIN" in value
    if isinstance(value, str):
        return "BEGIN" in value
    return False


def _load_private_key(value: str | bytes) -> Ed25519PrivateKey:
    """Загрузить приватный ключ Ed25519 из PEM PKCS8 или сырых 32 байт."""
    if _looks_like_pem(value):
        data = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError) as exc:
            raise LicenseError("Не удалось прочитать приватный ключ (PEM PKCS8).") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise LicenseError("Приватный ключ должен быть Ed25519.")
        return key
    return Ed25519PrivateKey.from_private_bytes(_decode_raw_key(value, role="приватный"))


def _load_public_key(value: str | bytes) -> Ed25519PublicKey:
    """Загрузить публичный ключ Ed25519 из PEM SPKI или сырых 32 байт."""
    if _looks_like_pem(value):
        data = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        if b"PRIVATE KEY" in data:
            return _load_private_key(value).public_key()
        try:
            key = serialization.load_pem_public_key(data)
        except (ValueError, TypeError) as exc:
            raise LicenseError("Не удалось прочитать публичный ключ (PEM SPKI).") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise LicenseError("Публичный ключ должен быть Ed25519.")
        return key
    return Ed25519PublicKey.from_public_bytes(_decode_raw_key(value, role="публичный"))


def _decode_raw_key(value: str | bytes, *, role: str) -> bytes:
    """Декодировать «сырой» 32-байтный ключ из bytes/hex/base64."""
    if isinstance(value, (bytes, bytearray)) and len(value) == 32:
        return bytes(value)
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("ascii")
        except UnicodeDecodeError as exc:
            raise LicenseError(
                f"Некорректный сырой {role} ключ: ожидается 32 байта, hex или base64."
            ) from exc
    elif isinstance(value, str):
        text = value
    else:
        raise LicenseError(f"Некорректный тип {role} ключа: {type(value).__name__}.")
    text = text.strip()
    if _HEX_KEY_RE.fullmatch(text):
        return bytes.fromhex(text)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(text + "=" * ((-len(text)) % 4))
        except (binascii.Error, ValueError):
            continue
        if len(raw) == 32:
            return raw
    raise LicenseError(
        f"Некорректный сырой {role} ключ: ожидается 32 байта, hex (64 символа) или base64."
    )
