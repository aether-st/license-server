# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Клиент ЮKassa: создание платежа, проверка статуса, возврат.

Сеть — единственное, что здесь происходит. Секретный ключ магазина никогда не
попадает в ответы API и логи: он уходит только в заголовок Basic Auth.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

import requests

log = logging.getLogger("asb.license_server.payments")

API_URL = "https://api.yookassa.ru/v3/payments"
REFUND_URL = "https://api.yookassa.ru/v3/refunds"
REQUEST_TIMEOUT = 20

SUCCESS_STATUSES = {"succeeded"}
PENDING_STATUSES = {"pending", "waiting_for_capture"}


class PaymentError(Exception):
    """Ошибка платёжной системы с текстом, пригодным для лога и оператора."""


@dataclass
class Payment:
    """Платёж в ЮKassa."""

    id: str
    status: str
    paid: bool
    amount: int
    confirmation_url: str
    description: str
    metadata: dict
    raw: dict

    @property
    def succeeded(self) -> bool:
        """Платёж успешно завершён."""
        return self.status in SUCCESS_STATUSES or self.paid


class YooKassaClient:
    """Минимальный клиент Payments API ЮKassa."""

    def __init__(self, shop_id: str, secret_key: str, *, timeout: int = REQUEST_TIMEOUT) -> None:
        if not shop_id or not secret_key:
            raise PaymentError("Не заданы YOOKASSA_SHOP_ID/YOOKASSA_SECRET_KEY.")
        self.shop_id = shop_id
        self.secret_key = secret_key
        self.timeout = timeout

    @property
    def _auth(self) -> tuple[str, str]:
        """Пара для Basic Auth."""
        return (self.shop_id, self.secret_key)

    def create_payment(
        self,
        *,
        amount_rub: int,
        description: str,
        return_url: str,
        metadata: dict,
        idempotence_key: str | None = None,
    ) -> Payment:
        """Создать платёж и вернуть ссылку на оплату.

        :param idempotence_key: ключ идемпотентности; повторный вызов с тем же
            ключом вернёт тот же платёж, а не создаст второй.
        """
        body = {
            "amount": {"value": f"{int(amount_rub)}.00", "currency": "RUB"},
            "capture": True,
            "confirmation": {"type": "redirect", "return_url": return_url},
            "description": description[:128],
            "metadata": metadata,
        }
        response = self._post(
            API_URL,
            body,
            idempotence_key=idempotence_key or str(uuid.uuid4()),
        )
        return self._to_payment(response)

    def get_payment(self, payment_id: str) -> Payment:
        """Прочитать платёж по идентификатору (источник истины по статусу)."""
        try:
            response = requests.get(
                f"{API_URL}/{payment_id}", auth=self._auth, timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise PaymentError(f"ЮKassa недоступна: {exc}") from exc
        if response.status_code != 200:
            raise PaymentError(
                f"ЮKassa вернула {response.status_code} на запрос платежа {payment_id}."
            )
        return self._to_payment(response.json())

    def create_refund(self, *, payment_id: str, amount_rub: int, description: str = "") -> dict:
        """Оформить возврат по платежу (по запросу покупателя)."""
        body = {
            "payment_id": payment_id,
            "amount": {"value": f"{int(amount_rub)}.00", "currency": "RUB"},
            "description": description[:128],
        }
        return self._post(REFUND_URL, body, idempotence_key=str(uuid.uuid4()))

    def _post(self, url: str, body: dict, *, idempotence_key: str) -> dict:
        """POST с Basic Auth и ключом идемпотентности."""
        try:
            response = requests.post(
                url,
                auth=self._auth,
                json=body,
                headers={"Idempotence-Key": idempotence_key, "Content-Type": "application/json"},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise PaymentError(f"ЮKassa недоступна: {exc}") from exc
        if response.status_code not in (200, 201):
            detail = _error_detail(response)
            log.warning("ЮKassa ответила %s: %s", response.status_code, detail)
            raise PaymentError(f"ЮKassa вернула {response.status_code}: {detail}")
        return response.json()

    @staticmethod
    def _to_payment(payload: dict) -> Payment:
        """Преобразовать ответ API в :class:`Payment`."""
        amount = payload.get("amount") or {}
        try:
            amount_rub = int(float(str(amount.get("value", "0"))))
        except (TypeError, ValueError):
            amount_rub = 0
        confirmation = payload.get("confirmation") or {}
        return Payment(
            id=str(payload.get("id") or ""),
            status=str(payload.get("status") or ""),
            paid=bool(payload.get("paid")),
            amount=amount_rub,
            confirmation_url=str(confirmation.get("confirmation_url") or ""),
            description=str(payload.get("description") or ""),
            metadata=payload.get("metadata") or {},
            raw=payload,
        )


def _error_detail(response: requests.Response) -> str:
    """Достать из ответа ЮKassa описание ошибки, не роняя обработку."""
    try:
        data = response.json()
    except ValueError:
        return response.text[:200]
    if isinstance(data, dict):
        return str(data.get("description") or data.get("type") or data)[:200]
    return str(data)[:200]
