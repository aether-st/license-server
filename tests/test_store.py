# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Проверки базы заказов и ключей: уникальность serial, история, статистика."""

from __future__ import annotations

import pytest

from license_server.store import Store


@pytest.fixture()
def store(tmp_path) -> Store:
    """Пустая база заказов."""
    return Store(tmp_path / "orders.db")


def test_order_lifecycle(store):
    """Заказ проходит путь создан → ждёт оплаты → оплачен → выдан."""
    order = store.create_order(
        tariff="month", plan=1, amount=499, machine_code="ABCD-EFGH-JKLM-NPQR", email="a@b.ru"
    )
    assert order.status == "created"
    assert order.is_open is True

    order = store.attach_payment(
        order.id, payment_id="pay-1", payment_url="https://yookassa.test/1", status="pending"
    )
    assert order.status == "pending"
    assert store.find_order_by_payment("pay-1").id == order.id

    order = store.mark_paid(order.id)
    assert order.status == "paid"
    assert order.paid_at is not None

    store.mark_issued(order.id)
    assert store.get_order(order.id).status == "issued"


def test_serial_numbers_are_unique_and_sequential(store):
    """Серийные номера ключей не повторяются."""
    serials = [store.next_serial(1000) for _ in range(5)]
    assert serials == [1000, 1001, 1002, 1003, 1004]
    assert store.peek_serial() == 1004


def test_licenses_are_stored_per_order(store):
    """По заказу хранится последний выпущенный ключ."""
    order = store.create_order(
        tariff="year", plan=12, amount=4499, machine_code="ABCD-EFGH-JKLM-NPQR"
    )
    license_obj = store.save_license(
        order_id=order.id,
        serial=store.next_serial(1000),
        key_id=1,
        token="ASB1-TEST",
        plan=12,
        days=365,
        machine_code="ABCD-EFGH-JKLM-NPQR",
        expires=2_000_000_000,
    )
    assert store.license_for_order(order.id).token == "ASB1-TEST"
    assert license_obj.expires_at.year >= 2033
    assert store.list_licenses()[0].serial == 1000


def test_duplicate_serial_rejected(store):
    """Один и тот же serial дважды сохранить нельзя (защита от повторов)."""
    import sqlite3

    order = store.create_order(
        tariff="month", plan=1, amount=499, machine_code="ABCD-EFGH-JKLM-NPQR"
    )
    for _ in range(2):
        store.save_license(
            order_id=order.id,
            serial=7777,
            key_id=1,
            token="ASB1-X",
            plan=1,
            days=30,
            machine_code="ABCD-EFGH-JKLM-NPQR",
            expires=2_000_000_000,
        )
        # Второй вызов падает на уникальном индексе — база не даёт выпустить дубль.
        with pytest.raises(sqlite3.IntegrityError):
            store.save_license(
                order_id=order.id,
                serial=7777,
                key_id=1,
                token="ASB1-Y",
                plan=1,
                days=30,
                machine_code="ABCD-EFGH-JKLM-NPQR",
                expires=2_000_000_000,
            )
        break


def test_stats_count_paid_money(store):
    """Статистика считает выданные ключи и оплаченную сумму."""
    first = store.create_order(tariff="month", plan=1, amount=499, machine_code="ABCD-EFGH-JKLM-NPQR")
    store.mark_paid(first.id)
    store.mark_issued(first.id)
    second = store.create_order(tariff="year", plan=12, amount=4499, machine_code="ZZZZ-YYYY-XXXX-WWWW")
    store.mark_paid(second.id)
    store.save_license(
        order_id=second.id,
        serial=store.next_serial(1000),
        key_id=1,
        token="ASB1-Z",
        plan=12,
        days=365,
        machine_code="ZZZZ-YYYY-XXXX-WWWW",
        expires=2_000_000_000,
    )
    store.mark_issued(second.id)

    stats = store.stats()
    assert stats["paid_total_rub"] == 4998
    assert stats["licenses_issued"] == 1
    assert stats["orders_by_status"]["issued"] == 2


def test_search_filters_orders(store):
    """Поиск в админке находит заказ по коду, почте и платежу."""
    order = store.create_order(
        tariff="month", plan=1, amount=499, machine_code="ABCD-EFGH-JKLM-NPQR", email="buyer@example.com"
    )
    store.attach_payment(order.id, payment_id="pay-42", payment_url="https://yookassa.test/42", status="pending")

    assert len(store.list_orders(search="ABCD")) == 1
    assert len(store.list_orders(search="buyer@")) == 1
    assert len(store.list_orders(search="pay-42")) == 1
    assert len(store.list_orders(search="nothing")) == 0
    assert len(store.list_orders(status="pending")) == 1
    assert len(store.list_orders(status="issued")) == 0


def test_unknown_order_raises(store):
    """Обращение к несуществующему заказу — понятное исключение."""
    with pytest.raises(KeyError):
        store.get_order(4242)
    assert store.find_order_by_payment("") is None
    assert store.license_for_order(4242) is None


def test_notified_error_is_visible_to_operator(store):
    """Ошибка отправки письма видна оператору в списке заказов."""
    order = store.create_order(
        tariff="month", plan=1, amount=499, machine_code="ABCD-EFGH-JKLM-NPQR", email="a@b.ru"
    )
    store.mark_notified(order.id, error="SMTP не настроен")
    assert "SMTP" in store.get_order(order.id).last_error

    store.mark_notified(order.id)
    assert store.get_order(order.id).notified_at is not None
