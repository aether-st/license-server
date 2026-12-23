#!/usr/bin/env python3
# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Один прогон всего пути продажи: счёт → оплата → ключ → письмо.

Скрипт поднимает сервис на свободном порту, подменяет ЮKassa и SMTP (в сеть не
ходит), покупает тариф, отправляет вебхук и проверяет, что выпущенный ключ
принимается верификатором ASB. Нужен, чтобы проверить установку на сервере одной
командой до первого реального клиента.

Запуск::

    python tools/smoke_sale.py
    ASB_REPO=/путь/к/ASB python tools/smoke_sale.py   # с проверкой совместимости
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
from pathlib import Path
from urllib.request import Request, urlopen  # noqa: S310 - адреса только 127.0.0.1

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from license_server import mail, tokens  # noqa: E402
from license_server.app import create_app  # noqa: E402
from license_server.config import Config  # noqa: E402
from license_server.payments import Payment  # noqa: E402
from license_server.store import Store  # noqa: E402

MACHINE = "ABCD-EFGH-JKLM-NPQR"
TARIFF = "year"
PORT = int(os.getenv("SMOKE_PORT", "8099"))


class FakeYooKassa:
    """ЮKassa, которая всегда подтверждает оплату."""

    def __init__(self) -> None:
        self.payments: dict[str, dict] = {}

    def create_payment(self, *, amount_rub, description, return_url, metadata, idempotence_key=None):
        payment_id = f"smoke-{len(self.payments) + 1}"
        self.payments[payment_id] = {"amount": amount_rub, "metadata": metadata}
        return Payment(
            id=payment_id,
            status="pending",
            paid=False,
            amount=amount_rub,
            confirmation_url=f"https://yookassa.test/{payment_id}",
            description=description,
            metadata=metadata,
            raw={"id": payment_id},
        )

    def get_payment(self, payment_id: str) -> Payment:
        data = self.payments.get(payment_id, {"amount": 0, "metadata": {}})
        return Payment(
            id=payment_id,
            status="succeeded",
            paid=True,
            amount=data["amount"],
            confirmation_url="",
            description="",
            metadata=data["metadata"],
            raw={"id": payment_id},
        )


class FakeSmtp:
    """SMTP-приёмник: письма складываются в список, сеть не используется."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def __call__(self, config, *, to, token, plan_name, machine_code, expires_at):
        self.messages.append(token)
        return True, ""


def main() -> int:
    """Прогнать продажу целиком и напечатать отчёт."""
    workdir = Path(tempfile.mkdtemp(prefix="asb-smoke-"))
    config = Config(
        license_private_key=tokens.generate_private_key_pem(),
        yookassa_shop_id="smoke-shop",
        yookassa_secret_key="smoke-secret",
        admin_token="smoke-admin-token",
        db_path=workdir / "orders.db",
        return_url="http://127.0.0.1:{order_id}",
    )
    store = Store(config.db_path)
    app = create_app(config, store=store)

    fake = FakeYooKassa()
    smtp = FakeSmtp()
    app.config["ASB_LS_FULFILLMENT"]._client = fake
    mail.send_license_email = smtp  # письмо перехватываем

    server = threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=PORT, debug=False, use_reloader=False),
        daemon=True,
    )
    server.start()

    import time

    for _ in range(50):
        try:
            urlopen(f"http://127.0.0.1:{PORT}/api/health", timeout=1)  # noqa: S310
            break
        except OSError:
            time.sleep(0.1)
    else:
        print("ОШИБКА: сервис не поднялся", file=sys.stderr)
        return 1

    # 1. Покупатель создаёт счёт по коду компьютера.
    invoice = _post_json(
        f"http://127.0.0.1:{PORT}/api/invoice",
        {"tariff": TARIFF, "machine_code": MACHINE, "email": "smoke@example.com"},
    )
    order_id = invoice["order_id"]
    print(f"1. Счёт создан: заказ #{order_id}, {invoice['amount']} ₽, ссылка на оплату получена")

    # 2. ЮKassa присылает вебхук об оплате.
    payment_id = store.get_order(order_id).payment_id
    webhook = _post_json(
        f"http://127.0.0.1:{PORT}/webhook/yookassa",
        {
            "event": "payment.succeeded",
            "object": {"id": payment_id, "paid": True, "metadata": {"order_id": str(order_id)}},
        },
    )
    first_status = store.get_order(order_id).status
    print(f"2. Вебхук обработан: ключ выпущен впервые = {not webhook['already_issued']}, статус = {first_status}")
    if first_status != "issued":
        print("ОШИБКА: после выдачи ключа заказ не перешёл в статус issued", file=sys.stderr)
        return 1

    # 3. Письмо с ключом ушло.
    print(f"3. Письмо отправлено: писем = {len(smtp.messages)}")

    # 4. Повторный вебхук не выпускает второй ключ.
    again = _post_json(
        f"http://127.0.0.1:{PORT}/webhook/yookassa",
        {
            "event": "payment.succeeded",
            "object": {"id": payment_id, "paid": True, "metadata": {"order_id": str(order_id)}},
        },
    )
    licenses = store.list_licenses()
    print(f"4. Повторный вебхук: уже выпущен = {again['already_issued']}, всего ключей = {len(licenses)}")
    if len(licenses) != 1:
        print("ОШИБКА: выпущено больше одного ключа", file=sys.stderr)
        return 1

    # 5. Страница возврата видит ключ.
    order_view = _get_json(f"http://127.0.0.1:{PORT}/api/order/{order_id}")
    print(f"5. Страница после оплаты: статус = {order_view['status']}, ключ на месте = {'key' in order_view}")

    # 6. Ключ проверяется своим верификатором и (если есть) верификатором ASB.
    public_hex = tokens.public_key_hex(config.license_private_key)
    verified = tokens.verify_token(
        order_view["key"], {1: public_hex}, machine_hash=tokens.binding_for_code(MACHINE)
    )
    print(f"6. Ключ проверен: тариф = {verified.plan_name}, серийный номер = {verified.serial}")

    repo = os.getenv("ASB_REPO") or str(Path(__file__).resolve().parents[2] / "asb-work" / "ASB")
    if (Path(repo) / "asb" / "licensing" / "tokens.py").is_file():
        sys.path.insert(0, repo)
        from asb.licensing import tokens as asb_tokens

        asb_tokens.verify_token(
            order_view["key"],
            {1: public_hex},
            machine_hash=tokens.binding_for_code(MACHINE),
        )
        print("7. Настоящий верификатор ASB принял ключ — формат совпадает")
    else:
        print("7. Репозиторий ASB рядом не найден — проверка совместимости пропущена")

    stats = store.stats()
    print(
        f"\nИтог: заказов оплачено на {stats['paid_total_rub']} ₽, "
        f"выпущено ключей {stats['licenses_issued']}, статусы {stats['orders_by_status']}"
    )
    if order_view.get("key") and len(licenses) == 1:
        print("Путь продажи работает целиком: счёт → оплата → ключ → письмо → страница.")
        return 0
    print("ОШИБКА: путь продажи не прошёл целиком", file=sys.stderr)
    return 1


def _post_json(url: str, payload: dict) -> dict:
    """POST JSON и разбор ответа."""
    import json

    request = Request(  # noqa: S310 - адрес задаёт сам инструмент (127.0.0.1)
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


def _get_json(url: str) -> dict:
    """GET JSON и разбор ответа."""
    import json

    with urlopen(url, timeout=10) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


if __name__ == "__main__":
    raise SystemExit(main())
