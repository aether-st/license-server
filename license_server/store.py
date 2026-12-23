# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Хранилище заказов и выпущенных ключей ASB (SQLite).

Зачем отдельная база: платёж и выдача ключа — это одна операция, которую нельзя
терять. Вебхук ЮKassa может прийти дважды (ЮKassa повторяет уведомления), сервер
может перезапуститься между оплатой и письмом. Поэтому заказ создаётся **до**
оплаты, а выдача ключа идемпотентна: повторный вебхук не выпускает второй ключ,
а возвращает уже выпущенный.

Схема:

* ``orders`` — заявка покупателя: тариф, код компьютера, статус, платёж;
* ``licenses`` — выпущенные ключи (по одному на оплаченный период);
* ``counters`` — сквозной нумератор ``serial`` для ключей.

Приватный ключ лицензий здесь не хранится — только сами токены.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

UTC = timezone(timedelta(0))

SQLITE_BUSY_TIMEOUT_MS = 5000

ORDER_STATUSES = ("created", "pending", "paid", "issued", "failed", "refunded")

SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tariff          TEXT    NOT NULL,
    plan            INTEGER NOT NULL,
    amount          INTEGER NOT NULL,
    machine_code    TEXT    NOT NULL,
    email           TEXT    NOT NULL DEFAULT '',
    comment         TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'created',
    payment_id      TEXT    NOT NULL DEFAULT '',
    payment_status  TEXT    NOT NULL DEFAULT '',
    payment_url     TEXT    NOT NULL DEFAULT '',
    source          TEXT    NOT NULL DEFAULT 'site',
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL,
    paid_at         TEXT,
    issued_at       TEXT,
    notified_at     TEXT,
    last_error      TEXT    NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_payment_id
    ON orders(payment_id) WHERE payment_id <> '';

CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at DESC);

CREATE TABLE IF NOT EXISTS licenses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id      INTEGER NOT NULL REFERENCES orders(id),
    serial        INTEGER NOT NULL,
    key_id        INTEGER NOT NULL,
    token         TEXT    NOT NULL,
    plan          INTEGER NOT NULL,
    days          INTEGER NOT NULL,
    machine_code  TEXT    NOT NULL DEFAULT '',
    expires       INTEGER NOT NULL,
    issued_at     TEXT    NOT NULL,
    email_sent_at TEXT,
    email_error   TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_licenses_order ON licenses(order_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_serial ON licenses(serial);

CREATE TABLE IF NOT EXISTS counters (
    name  TEXT    PRIMARY KEY,
    value INTEGER NOT NULL
);
"""


@dataclass
class Order:
    """Заявка покупателя."""

    id: int
    tariff: str
    plan: int
    amount: int
    machine_code: str
    email: str
    comment: str
    status: str
    payment_id: str
    payment_status: str
    payment_url: str
    source: str
    created_at: str
    updated_at: str
    paid_at: str | None
    issued_at: str | None
    notified_at: str | None
    last_error: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Order":
        """Собрать объект из строки результата запроса."""
        return cls(**{key: row[key] for key in row.keys()})

    @property
    def is_open(self) -> bool:
        """Заказ ещё ждёт оплаты (можно переиспользовать платёжную ссылку)."""
        return self.status in {"created", "pending"}


@dataclass
class License:
    """Выпущенный лицензионный ключ."""

    id: int
    order_id: int
    serial: int
    key_id: int
    token: str
    plan: int
    days: int
    machine_code: str
    expires: int
    issued_at: str
    email_sent_at: str | None
    email_error: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "License":
        """Собрать объект из строки результата запроса."""
        return cls(**{key: row[key] for key in row.keys()})

    @property
    def expires_at(self) -> datetime:
        """Момент окончания действия ключа в UTC."""
        return datetime.fromtimestamp(self.expires, tz=UTC)


def now_iso() -> str:
    """Текущий момент в ISO 8601 (UTC)."""
    return datetime.now(UTC).isoformat()


class Store:
    """Доступ к базе заказов и ключей."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self._init_db()

    @contextmanager
    def _connect(self):
        """Соединение с базой (WAL, таймаут на блокировки, словарные строки)."""
        conn = sqlite3.connect(self.path, timeout=SQLITE_BUSY_TIMEOUT_MS / 1000)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Создать схему, если её ещё нет."""
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            conn.commit()

    # ---------- заказы ----------

    def create_order(
        self,
        *,
        tariff: str,
        plan: int,
        amount: int,
        machine_code: str,
        email: str = "",
        comment: str = "",
        source: str = "site",
    ) -> Order:
        """Создать заявку до обращения к платёжной системе."""
        moment = now_iso()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO orders (tariff, plan, amount, machine_code, email, comment,
                                    status, source, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'created', ?, ?, ?)
                """,
                (tariff, plan, amount, machine_code, email, comment, source, moment, moment),
            )
            conn.commit()
            order_id = int(cursor.lastrowid)
        return self.get_order(order_id)

    def get_order(self, order_id: int) -> Order:
        """Заказ по идентификатору."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        if row is None:
            raise KeyError(f"Заказ {order_id} не найден.")
        return Order.from_row(row)

    def find_order_by_payment(self, payment_id: str) -> Order | None:
        """Заказ по идентификатору платежа в ЮKassa."""
        if not payment_id:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM orders WHERE payment_id = ?", (payment_id,)
            ).fetchone()
        return Order.from_row(row) if row else None

    def attach_payment(self, order_id: int, *, payment_id: str, payment_url: str, status: str) -> Order:
        """Привязать созданный платёж к заказу."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE orders
                   SET payment_id = ?, payment_url = ?, payment_status = ?,
                       status = ?, updated_at = ?
                 WHERE id = ?
                """,
                (payment_id, payment_url, status, "pending", now_iso(), order_id),
            )
            conn.commit()
        return self.get_order(order_id)

    def mark_paid(self, order_id: int, *, payment_status: str = "succeeded") -> Order:
        """Отметить заказ оплаченным (до выпуска ключа).

        Заказ, по которому ключ уже выпущен, остаётся в статусе ``issued``:
        ЮKassa повторяет уведомления, и повторный вебхук не должен откатывать
        состояние назад.
        """
        moment = now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE orders
                   SET status = CASE WHEN status = 'issued' THEN 'issued' ELSE 'paid' END,
                       payment_status = ?, paid_at = COALESCE(paid_at, ?), updated_at = ?
                 WHERE id = ?
                """,
                (payment_status, moment, moment, order_id),
            )
            conn.commit()
        return self.get_order(order_id)

    def mark_failed(self, order_id: int, *, status: str = "failed", error: str = "") -> Order:
        """Отметить заказ неуспешным (отмена платежа, ошибка выдачи)."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE orders SET status = ?, last_error = ?, updated_at = ? WHERE id = ?",
                (status, error[:500], now_iso(), order_id),
            )
            conn.commit()
        return self.get_order(order_id)

    def mark_issued(self, order_id: int, *, error: str = "") -> Order:
        """Отметить, что ключ выпущен (и, возможно, отправлен)."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE orders
                   SET status = 'issued', issued_at = COALESCE(issued_at, ?),
                       last_error = ?, updated_at = ?
                 WHERE id = ?
                """,
                (now_iso(), error[:500], now_iso(), order_id),
            )
            conn.commit()
        return self.get_order(order_id)

    def mark_notified(self, order_id: int, *, error: str = "") -> None:
        """Отметить результат уведомления покупателя.

        Успешная отправка обновляет ``notified_at``; неуспешная — пишет причину в
        ``last_error``, чтобы оператор увидел её в админке и отправил ключ вручную.
        """
        with self._connect() as conn:
            if error:
                conn.execute(
                    "UPDATE orders SET last_error = ?, updated_at = ? WHERE id = ?",
                    (f"письмо не отправлено: {error}"[:500], now_iso(), order_id),
                )
            else:
                conn.execute(
                    "UPDATE orders SET notified_at = ?, updated_at = ? WHERE id = ?",
                    (now_iso(), now_iso(), order_id),
                )
            conn.commit()

    def list_orders(
        self, *, status: str = "", limit: int = 100, offset: int = 0, search: str = ""
    ) -> list[Order]:
        """Последние заказы с фильтрами для админки."""
        query = "SELECT * FROM orders"
        conditions: list[str] = []
        params: list[object] = []
        if status:
            conditions.append("status = ?")
            params.append(status)
        if search:
            conditions.append("(machine_code LIKE ? OR email LIKE ? OR payment_id LIKE ? OR id = ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like, like, int(search) if search.strip().isdigit() else -1])
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 500)), max(0, int(offset))])
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [Order.from_row(row) for row in rows]

    # ---------- ключи ----------

    def next_serial(self, start: int = 1000) -> int:
        """Выдать следующий сквозной серийный номер ключа."""
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM counters WHERE name = 'serial'").fetchone()
            if row is None:
                value = int(start)
                conn.execute(
                    "INSERT INTO counters (name, value) VALUES ('serial', ?)", (value,)
                )
            else:
                value = int(row["value"]) + 1
                conn.execute("UPDATE counters SET value = ? WHERE name = 'serial'", (value,))
            conn.commit()
        return value

    def peek_serial(self) -> int | None:
        """Текущее значение нумератора (для диагностики)."""
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM counters WHERE name = 'serial'").fetchone()
        return int(row["value"]) if row else None

    def save_license(
        self,
        *,
        order_id: int,
        serial: int,
        key_id: int,
        token: str,
        plan: int,
        days: int,
        machine_code: str,
        expires: int,
    ) -> License:
        """Сохранить выпущенный ключ."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO licenses (order_id, serial, key_id, token, plan, days,
                                      machine_code, expires, issued_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (order_id, serial, key_id, token, plan, days, machine_code, expires, now_iso()),
            )
            conn.commit()
            license_id = int(cursor.lastrowid)
        return self.get_license(license_id)

    def get_license(self, license_id: int) -> License:
        """Ключ по идентификатору."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM licenses WHERE id = ?", (license_id,)).fetchone()
        if row is None:
            raise KeyError(f"Ключ {license_id} не найден.")
        return License.from_row(row)

    def license_for_order(self, order_id: int) -> License | None:
        """Последний ключ, выпущенный по заказу."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM licenses WHERE order_id = ? ORDER BY id DESC LIMIT 1", (order_id,)
            ).fetchone()
        return License.from_row(row) if row else None

    def list_licenses(self, *, limit: int = 100, offset: int = 0) -> list[License]:
        """Последние выпущенные ключи."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM licenses ORDER BY id DESC LIMIT ? OFFSET ?",
                (max(1, min(int(limit), 500)), max(0, int(offset))),
            ).fetchall()
        return [License.from_row(row) for row in rows]

    def mark_email_sent(self, license_id: int, *, error: str = "") -> None:
        """Отметить результат отправки письма с ключом."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE licenses SET email_sent_at = ?, email_error = ? WHERE id = ?",
                (now_iso() if not error else None, error[:500], license_id),
            )
            conn.commit()

    # ---------- статистика ----------

    def stats(self) -> dict:
        """Сводка для оператора: сколько заказов и на какую сумму оплачено."""
        with self._connect() as conn:
            orders = conn.execute(
                "SELECT status, COUNT(*) AS count FROM orders GROUP BY status"
            ).fetchall()
            paid = conn.execute(
                "SELECT COALESCE(SUM(amount), 0) AS total FROM orders WHERE status = 'issued'"
            ).fetchone()
            keys = conn.execute("SELECT COUNT(*) AS count FROM licenses").fetchone()
        return {
            "orders_by_status": {row["status"]: row["count"] for row in orders},
            "paid_total_rub": int(paid["total"]) if paid else 0,
            "licenses_issued": int(keys["count"]) if keys else 0,
        }
