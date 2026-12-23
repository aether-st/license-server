# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Сквозные проверки HTTP-сервиса: счёт → оплата → ключ → письмо.

ЮKassa полностью подменяется: сеть в тестах не используется. Вебхук проверяется
и на «правильном» пути, и на попытке выпустить ключ по неоплаченному платежу.
"""

from __future__ import annotations

import pytest

from license_server import tokens
from license_server.app import create_app
from license_server.config import Config
from license_server.payments import Payment, PaymentError
from license_server.store import Store

MACHINE = "ABCD-EFGH-JKLM-NPQR"
OTHER_MACHINE = "ZZZZ-YYYY-XXXX-WWWW"


class FakeYooKassa:
    """Подмена клиента ЮKassa: создаёт платежи и отдаёт их по идентификатору."""

    def __init__(self, *, status: str = "pending") -> None:
        self.status = status
        self.created: list[dict] = []
        self.refunds: list[dict] = []

    def create_payment(self, *, amount_rub, description, return_url, metadata, idempotence_key=None):
        """Создать платёж со статусом, заданным в тесте."""
        self.created.append(
            {
                "amount": amount_rub,
                "description": description,
                "return_url": return_url,
                "metadata": metadata,
                "idempotence_key": idempotence_key,
            }
        )
        payment_id = f"test-payment-{len(self.created)}"
        return Payment(
            id=payment_id,
            status="pending",
            paid=False,
            amount=amount_rub,
            confirmation_url=f"https://yookassa.test/confirm/{payment_id}",
            description=description,
            metadata=metadata,
            raw={"id": payment_id},
        )

    def get_payment(self, payment_id: str) -> Payment:
        """Отдать платёж в состоянии, заданном тестом (источник истины)."""
        return Payment(
            id=payment_id,
            status=self.status,
            paid=self.status == "succeeded",
            amount=499,
            confirmation_url="",
            description="",
            metadata={},
            raw={"id": payment_id, "status": self.status},
        )

    def create_refund(self, *, payment_id, amount_rub, description=""):
        """Зафиксировать возврат."""
        self.refunds.append({"payment_id": payment_id, "amount": amount_rub})
        return {"id": "refund-1", "status": "succeeded"}


@pytest.fixture()
def config(tmp_path) -> Config:
    """Конфигурация сервиса с тестовым мастер-ключом."""
    return Config(
        license_private_key=tokens.generate_private_key_pem(),
        license_key_id=1,
        license_serial_start=1000,
        yookassa_shop_id="test-shop",
        yookassa_secret_key="test-secret",
        admin_token="test-admin-token",
        db_path=tmp_path / "orders.db",
    )


@pytest.fixture()
def store(config) -> Store:
    """Хранилище на временной базе."""
    return Store(config.db_path)


@pytest.fixture()
def fake_payments() -> FakeYooKassa:
    """Подменный клиент ЮKassa, который видят и счёт, и вебхук."""
    return FakeYooKassa()


@pytest.fixture()
def app(config, store, fake_payments, monkeypatch):
    """Приложение с подменённым клиентом ЮKassa (сеть не используется)."""
    import license_server.fulfillment as fulfillment_module

    monkeypatch.setattr(fulfillment_module, "build_client", lambda _config: fake_payments)
    application = create_app(config, store=store)
    application.config["ASB_LS_FULFILLMENT"]._client = fake_payments
    application.config["TESTING"] = True
    return application


@pytest.fixture()
def client(app):
    """Тестовый HTTP-клиент."""
    return app.test_client()


@pytest.fixture()
def public_hex(config) -> str:
    """Публичный ключ для проверки выпущенных токенов."""
    return tokens.public_key_hex(config.license_private_key)


def make_invoice(client, tariff: str = "month", machine: str = MACHINE, **extra):
    """Создать счёт через API."""
    return client.post("/api/invoice", json={"tariff": tariff, "machine_code": machine, **extra})


def test_invoice_requires_valid_machine_code(client):
    """Без корректного кода компьютера счёт не создаётся."""
    response = client.post("/api/invoice", json={"tariff": "month"})
    assert response.status_code == 400
    assert "XXXX-XXXX-XXXX-XXXX" in response.get_json()["error"]

    response = client.post("/api/invoice", json={"tariff": "month", "machine_code": "ABC"})
    assert response.status_code == 400

    response = client.post("/api/invoice", json={"tariff": "nope", "machine_code": MACHINE})
    assert response.status_code == 400


def test_invoice_creates_payment_and_stores_order(client, store, app, fake_payments):
    """Счёт создаёт заказ и платёж, а metadata несёт заказ и код компьютера."""
    response = make_invoice(client, "3month", email="buyer@example.com")
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["amount"] == 1299
    assert data["payment_url"].startswith("https://yookassa.test/confirm/")

    order = store.get_order(data["order_id"])
    assert order.status == "pending"
    assert order.machine_code == MACHINE
    assert order.email == "buyer@example.com"

    sent = fake_payments.created[0]
    assert sent["metadata"]["order_id"] == str(order.id)
    assert sent["metadata"]["machine_code"] == MACHINE
    assert sent["metadata"]["tariff"] == "3month"


def test_invoice_reuses_open_payment_for_same_machine(client, store):
    """Повторная заявка на тот же тариф и компьютер не создаёт второй платёж."""
    first = make_invoice(client, "month").get_json()
    second = make_invoice(client, "month").get_json()
    assert second["reused"] is True
    assert second["order_id"] == first["order_id"]

    other = make_invoice(client, "year").get_json()
    assert other["order_id"] != first["order_id"]


def test_webhook_issues_key_bound_to_machine(client, store, public_hex, fake_payments):
    """Оплата → ключ, привязанный к компьютеру покупателя."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id

    # Платёж ещё не оплачен — ключ выпускать нельзя.
    fake_payments.status = "pending"
    response = client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
    assert response.status_code == 200
    assert response.get_json()["ignored"] == "payment not confirmed"
    assert store.license_for_order(order_id) is None

    # Оплата подтверждена — ключ выпускается.
    fake_payments.status = "succeeded"
    response = client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
    assert response.status_code == 200
    assert response.get_json()["ok"] is True

    license_obj = store.license_for_order(order_id)
    assert license_obj is not None
    assert license_obj.machine_code == MACHINE
    verified = tokens.verify_token(
        license_obj.token,
        {1: public_hex},
        machine_hash=tokens.binding_for_code(MACHINE),
    )
    assert verified.plan == 1

    order = store.get_order(order_id)
    assert order.status == "issued"
    assert order.paid_at is not None
    assert order.issued_at is not None


def test_webhook_is_idempotent(client, store, fake_payments):
    """Повторное уведомление ЮKassa не выпускает второй ключ."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"

    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
    first = store.license_for_order(order_id)
    response = client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
    second = store.license_for_order(order_id)

    assert response.get_json()["already_issued"] is True
    assert first.token == second.token
    assert len(store.list_licenses()) == 1


def test_repeated_webhook_keeps_order_issued(client, store, fake_payments):
    """Повторный вебхук не откатывает статус уже выданного заказа.

    ЮKassa повторяет уведомления, и без этой защиты заказ возвращался в «оплачен»,
    хотя ключ уже выпущен и отправлен покупателю.
    """
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"

    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
    assert store.get_order(order_id).status == "issued"
    first_paid_at = store.get_order(order_id).paid_at

    for _ in range(3):
        response = client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
        assert response.status_code == 200
        order = store.get_order(order_id)
        assert order.status == "issued", "повторный вебхук откатил статус заказа"
        assert order.paid_at == first_paid_at
    assert len(store.list_licenses()) == 1


def test_webhook_ignores_unknown_payment(client, store):
    """Уведомление по незнакомому платежу не выпускает ключ."""
    response = client.post(
        "/webhook/yookassa",
        json={"event": "payment.succeeded", "object": {"id": "unknown-payment", "metadata": {}}},
    )
    assert response.status_code == 200
    assert response.get_json()["ignored"] == "unknown payment"
    assert store.list_licenses() == []


def test_webhook_ignores_other_events(client, store):
    """Другие события (отмена, возврат) не выпускают ключ."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    response = client.post(
        "/webhook/yookassa",
        json={"event": "payment.canceled", "object": {"id": payment_id, "metadata": {"order_id": str(order_id)}}},
    )
    assert response.get_json()["ignored"] == "payment.canceled"
    assert store.license_for_order(order_id) is None


def test_order_status_returns_key_after_issue(client, store, fake_payments):
    """Страница возврата получает ключ, как только он выпущен."""
    order_id = make_invoice(client, "year").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"
    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))

    data = client.get(f"/api/order/{order_id}").get_json()
    assert data["status"] == "issued"
    assert data["key"].startswith("ASB1-")
    assert data["machine_code"] == MACHINE
    assert data["expires_at"]

    assert client.get("/api/order/99999").status_code == 404


def test_admin_requires_token(client):
    """Без токена админские методы недоступны."""
    assert client.get("/api/admin/orders").status_code == 401
    assert client.post("/api/admin/issue", json={}).status_code == 401

    bad = client.post("/api/admin/login", json={"token": "wrong"})
    assert bad.status_code == 401

    good = client.post("/api/admin/login", json={"token": "test-admin-token"})
    assert good.status_code == 200


def test_admin_manual_issue_creates_key_and_order(client, store, public_hex):
    """Ручная выдача: ключ для перевода на карту, без оплаты через ЮKassa."""
    response = client.post(
        "/api/admin/issue",
        json={"tariff": "6month", "machine_code": "abcd-efgh-jklm-npqr", "email": "bank@example.com"},
        headers={"X-Admin-Token": "test-admin-token"},
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["key"].startswith("ASB1-")
    assert data["plan"] == "6 месяцев"
    assert data["email_sent"] is False  # SMTP в тестах не настроен

    order = store.get_order(data["order_id"])
    assert order.source == "manual"
    assert order.status == "issued"
    assert order.machine_code == MACHINE
    assert "SMTP" in order.last_error

    verified = tokens.verify_token(
        data["key"], {1: public_hex}, machine_hash=tokens.binding_for_code(MACHINE)
    )
    assert verified.plan == 6


def test_admin_manual_issue_validates_tariff_and_code(client):
    """Ручная выдача проверяет тариф и код компьютера."""
    headers = {"X-Admin-Token": "test-admin-token"}
    bad_tariff = client.post(
        "/api/admin/issue", json={"tariff": "nope", "machine_code": MACHINE}, headers=headers
    )
    assert bad_tariff.status_code == 400
    bad_code = client.post(
        "/api/admin/issue", json={"tariff": "month", "machine_code": "!!!"}, headers=headers
    )
    assert bad_code.status_code == 400


def test_admin_orders_and_key_views(client, store, fake_payments):
    """Админка показывает заказы, статистику и выпущенный ключ."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"
    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))

    headers = {"X-Admin-Token": "test-admin-token"}
    listing = client.get("/api/admin/orders", headers=headers).get_json()
    assert listing["stats"]["licenses_issued"] == 1
    assert listing["stats"]["paid_total_rub"] == 499
    assert any(order["id"] == order_id and order["serial"] for order in listing["orders"])

    filtered = client.get("/api/admin/orders?status=issued", headers=headers).get_json()
    assert len(filtered["orders"]) == 1

    key = client.get(f"/api/admin/orders/{order_id}/key", headers=headers).get_json()
    assert key["token"].startswith("ASB1-")
    assert key["serial"] >= 1000


def test_admin_refund_marks_order(client, store, fake_payments):
    """Возврат помечает заказ и уходит в ЮKassa."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"
    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))

    headers = {"X-Admin-Token": "test-admin-token"}
    response = client.post(f"/api/admin/orders/{order_id}/refund", headers=headers)
    assert response.status_code == 200
    assert store.get_order(order_id).status == "refunded"
    assert fake_payments.refunds[0]["amount"] == 499


def test_resend_without_key_is_rejected(client, store):
    """Переслать письмо по заказу без ключа нельзя — понятная ошибка."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    response = client.post(
        f"/api/admin/orders/{order_id}/resend", headers={"X-Admin-Token": "test-admin-token"}
    )
    assert response.status_code == 400
    assert "не выпущен" in response.get_json()["error"]


def test_health_reports_missing_mail(client):
    """Диагностика честно сообщает, что SMTP не настроен."""
    data = client.get("/api/health").get_json()
    assert data["ok"] is True
    assert data["yookassa"] is True
    assert data["mail"] is False
    assert any("SMTP" in issue for issue in data["issues"])


def test_tariffs_endpoint_matches_price_list(client):
    """Витрина отдаёт те же цены, что в прайс-листе ASB."""
    data = client.get("/api/tariffs").get_json()
    prices = {item["code"]: item["price"] for item in data["tariffs"]}
    assert prices == {"month": 499, "3month": 1299, "6month": 2399, "year": 4499}


def test_payment_error_does_not_issue_key(client, store, monkeypatch):
    """Сбой на стороне ЮKassa не выпускает ключ и помечает заказ."""
    order_id = make_invoice(client, "month").get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id

    def boom(_payment_id):
        raise PaymentError("ЮKassa недоступна: timeout")

    monkeypatch.setattr(client.application.config["ASB_LS_FULFILLMENT"], "payment_confirmed", boom)
    response = client.post("/webhook/yookassa", json=_notification(order_id, payment_id))
    assert response.status_code == 500  # ЮKassa повторит уведомление
    assert store.license_for_order(order_id) is None
    assert "timeout" in store.get_order(order_id).last_error


@pytest.mark.parametrize(
    ("tariff", "days", "plan_name"),
    [("month", 30, "1 месяц"), ("3month", 90, "3 месяца"), ("6month", 180, "6 месяцев"), ("year", 365, "1 год")],
)
def test_every_tariff_issues_correct_terms(client, store, public_hex, tariff, days, plan_name, fake_payments):
    """По каждому тарифу выпускается ключ с правильным сроком и названием."""
    order_id = make_invoice(client, tariff).get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"
    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))

    license_obj = store.license_for_order(order_id)
    verified = tokens.verify_token(
        license_obj.token, {1: public_hex}, machine_hash=tokens.binding_for_code(MACHINE)
    )
    expected = tokens.PLAN_DAYS[verified.plan]
    assert expected == days
    assert verified.plan_name == plan_name
    assert license_obj.days == days


def test_key_of_one_machine_is_useless_on_another(client, store, public_hex, fake_payments):
    """Ключ, выпущенный по одному коду, не подходит другому компьютеру."""
    order_id = make_invoice(client, "month", machine=MACHINE).get_json()["order_id"]
    payment_id = store.get_order(order_id).payment_id
    fake_payments.status = "succeeded"
    client.post("/webhook/yookassa", json=_notification(order_id, payment_id))

    token = store.license_for_order(order_id).token
    with pytest.raises(tokens.LicenseError, match="другому компьютеру"):
        tokens.verify_token(
            token, {1: public_hex}, machine_hash=tokens.binding_for_code(OTHER_MACHINE)
        )


def _notification(order_id: int, payment_id: str) -> dict:
    """Собрать уведомление ЮKassa об успешной оплате."""
    return {
        "type": "notification",
        "event": "payment.succeeded",
        "object": {
            "id": payment_id,
            "status": "succeeded",
            "paid": True,
            "metadata": {"order_id": str(order_id)},
        },
    }
