# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Проверки выпуска и проверки токенов (без сети и без ASB под рукой)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from license_server import tokens


@pytest.fixture()
def keypair() -> tuple[str, str]:
    """Тестовая мастер-пара: (приватный PEM, hex публичного)."""
    private_pem = tokens.generate_private_key_pem()
    return private_pem, tokens.public_key_hex(private_pem)


def test_issue_and_verify_bound(keypair):
    """Свой ключ проходит свою же проверку и привязан к коду."""
    private_pem, public_hex = keypair
    issued = tokens.issue_license(
        private_pem, plan="month", machine_code="ABCD-EFGH-JKLM-NPQR", serial=11
    )
    assert issued.token.startswith("ASB1-")
    assert issued.days == 30
    assert issued.plan_name == "1 месяц"

    verified = tokens.verify_token(
        issued.token,
        {1: public_hex},
        machine_hash=tokens.binding_for_code("ABCD-EFGH-JKLM-NPQR"),
    )
    assert verified.bound_to_machine is True
    assert verified.serial == 11
    assert verified.expires == issued.expires


def test_issue_unbound_works_on_any_machine(keypair):
    """Ключ без привязки принимается на любом компьютере."""
    private_pem, public_hex = keypair
    issued = tokens.issue_unbound_license(private_pem, plan="month", serial=12)
    assert issued.machine_code is None
    verified = tokens.verify_token(issued.token, {1: public_hex}, machine_hash=None)
    assert verified.bound_to_machine is False


def test_expired_token_rejected(keypair):
    """Просроченный ключ не проходит проверку."""
    private_pem, public_hex = keypair
    long_ago = datetime.now(timezone.utc) - timedelta(days=400)
    issued = tokens.issue_license(
        private_pem, plan="month", machine_code="ABCD-EFGH-JKLM-NPQR", serial=13, now=long_ago
    )
    with pytest.raises(tokens.LicenseError, match="истёк"):
        tokens.verify_token(issued.token, {1: public_hex})


def test_tampered_token_rejected(keypair):
    """Подмена символа в токене ломает подпись."""
    private_pem, public_hex = keypair
    issued = tokens.issue_license(
        private_pem, plan="year", machine_code="ABCD-EFGH-JKLM-NPQR", serial=14
    )
    body = issued.token.replace("-", "")
    flip = "B" if body[8] != "B" else "C"
    tampered = f"{body[:8]}{flip}{body[9:]}"
    with pytest.raises(tokens.LicenseError):
        tokens.verify_token(tampered, {1: public_hex})


def test_machine_code_normalization():
    """Код компьютера принимается с дефисами и без, приводится к канону."""
    assert tokens.format_machine_code("abcdefghjklmnpqr") == "ABCD-EFGH-JKLM-NPQR"
    assert tokens.normalize_machine_code("ABCD-EFGH-JKLM-NPQR") == "ABCDEFGHJKLMNPQR"
    with pytest.raises(tokens.LicenseError):
        tokens.format_machine_code("ABC")
    with pytest.raises(tokens.LicenseError):
        tokens.format_machine_code("IIII-IIII-IIII-IIII")  # I не входит в Base32


def test_code_from_fingerprint_matches_issue_by_code(keypair):
    """Ключ по отпечатку и ключ по коду компьютера дают одну привязку."""
    private_pem, public_hex = keypair
    fingerprint = "ab" * 32
    code = tokens.code_from_fingerprint(fingerprint)
    token = tokens.issue_token(
        private_pem,
        plan=1,
        machine_hash=tokens.binding_for_code(code),
        serial=15,
    )
    verified = tokens.verify_token(token, {1: public_hex}, machine_hash=tokens.binding_for_code(code))
    assert verified.serial == 15


def test_plan_code_aliases():
    """Тарифы принимаются и кодом, и названием из витрины."""
    assert tokens.plan_code("month") == 1
    assert tokens.plan_code("3month") == 3
    assert tokens.plan_code("6month") == 6
    assert tokens.plan_code("year") == 12
    assert tokens.plan_code(12) == 12
    with pytest.raises(tokens.LicenseError):
        tokens.plan_code("lifetime")


def test_tariff_prices_match_price_list():
    """Цены витрины совпадают с прайс-листом ASB."""
    assert tokens.TARIFFS["month"][1] == 499
    assert tokens.TARIFFS["3month"][1] == 1299
    assert tokens.TARIFFS["6month"][1] == 2399
    assert tokens.TARIFFS["year"][1] == 4499


def test_public_key_hex_matches_public_key(keypair):
    """``public_key_hex`` даёт тот самый публичный ключ для ASB_LICENSE_PUBKEYS."""
    private_pem, public_hex = keypair
    issued = tokens.issue_license(
        private_pem, plan="month", machine_code="ABCD-EFGH-JKLM-NPQR", serial=16
    )
    verified = tokens.verify_token(
        issued.token,
        {1: public_hex},
        machine_hash=tokens.binding_for_code("ABCD-EFGH-JKLM-NPQR"),
    )
    assert verified.serial == 16
    assert tokens.public_key_hex(private_pem) == public_hex


def test_private_key_rejects_garbage():
    """Мусор вместо ключа — понятная ошибка, а не падение."""
    with pytest.raises(tokens.LicenseError):
        tokens.issue_token("не-ключ", plan=1, serial=1)
    assert tokens.generate_private_key_pem().startswith("-----BEGIN PRIVATE KEY-----")
    raw = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    assert len(raw) == 32
