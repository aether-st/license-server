# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Проверка, что наш токен принимает настоящий ASB.

Это самый важный тест сервиса: если формат токена или алгоритм привязки разойдётся
с приложением, покупатель оплатит и получит нерабочий ключ. Тест импортирует
верификатор прямо из репозитория ASB (переменная окружения ``ASB_REPO`` или
соседняя папка ``asb-work/ASB``); если репозитория рядом нет — тест пропускается.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from license_server import tokens

CANDIDATE_PATHS = (
    os.getenv("ASB_REPO", ""),
    str(Path(__file__).resolve().parents[2] / "asb-work" / "ASB"),
    str(Path.home() / "Рабочий стол" / "ASB"),
)


def _asb_repo() -> Path | None:
    """Найти локальный репозиторий ASB для проверки совместимости."""
    for candidate in CANDIDATE_PATHS:
        if not candidate:
            continue
        path = Path(candidate)
        if (path / "asb" / "licensing" / "tokens.py").is_file():
            return path
    return None


@pytest.fixture(scope="module")
def asb_modules():
    """Импортировать настоящие модули лицензирования ASB."""
    repo = _asb_repo()
    if repo is None:
        pytest.skip("Репозиторий ASB не найден рядом — совместимость не проверить.")
    sys.path.insert(0, str(repo))
    try:
        from asb.licensing import machine as asb_machine
        from asb.licensing import tokens as asb_tokens
    finally:
        if str(repo) in sys.path:
            sys.path.remove(str(repo))
    return asb_tokens, asb_machine


@pytest.fixture()
def keypair() -> tuple[str, str]:
    """Тестовая мастер-пара: (приватный PEM, hex публичного)."""
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_hex = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    return private_pem, public_hex


def test_machine_binding_matches_asb(asb_modules, keypair):
    """Привязка к коду компьютера считается точно так же, как в ASB."""
    _asb_tokens, asb_machine = asb_modules
    for code in ("ABCD-EFGH-JKLM-NPQR", "AAAA-BBBB-CCCC-DDDD", "2345-6789-ABCD-EFGH"):
        ours = tokens.binding_for_code(code)
        theirs = asb_machine.binding_for_code(code)
        assert ours == theirs, f"привязка разошлась для кода {code}"


def test_issued_key_verifies_in_asb(asb_modules, keypair):
    """Ключ, выпущенный сервисом, активируется настоящим ASB."""
    asb_tokens, asb_machine = asb_modules
    private_pem, public_hex = keypair

    issued = tokens.issue_license(
        private_pem, plan="3month", machine_code="ABCD-EFGH-JKLM-NPQR", serial=4242
    )
    # Верифицируем ровно тем же кодом, что использует приложение.
    verified = asb_tokens.verify_token(
        issued.token,
        {1: public_hex},
        machine_hash=asb_machine.binding_for_code("ABCD-EFGH-JKLM-NPQR"),
    )
    assert verified.plan == 3
    assert verified.serial == 4242
    assert verified.key_id == 1
    assert verified.expires == issued.expires
    assert verified.plan_name == "3 месяца"


def test_asb_rejects_wrong_machine(asb_modules, keypair):
    """Ключ не активируется на другом компьютере — иначе он бесполезен как лицензия."""
    asb_tokens, asb_machine = asb_modules
    private_pem, public_hex = keypair
    issued = tokens.issue_license(
        private_pem, plan="month", machine_code="ABCD-EFGH-JKLM-NPQR", serial=1
    )
    with pytest.raises(asb_tokens.LicenseError):
        asb_tokens.verify_token(
            issued.token,
            {1: public_hex},
            machine_hash=asb_machine.binding_for_code("ZZZZ-YYYY-XXXX-WWWW"),
        )


def test_asb_rejects_foreign_signature(asb_modules):
    """Ключ, подписанный чужим мастер-ключом, ASB не принимает."""
    asb_tokens, asb_machine = asb_modules
    attacker = Ed25519PrivateKey.generate()
    attacker_pem = attacker.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    issued = tokens.issue_license(
        attacker_pem, plan="year", machine_code="ABCD-EFGH-JKLM-NPQR", serial=7
    )
    real_public_hex = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    with pytest.raises(asb_tokens.LicenseError):
        asb_tokens.verify_token(
            issued.token,
            {1: real_public_hex},
            machine_hash=asb_machine.binding_for_code("ABCD-EFGH-JKLM-NPQR"),
        )
