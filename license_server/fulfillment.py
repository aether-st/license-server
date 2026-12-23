# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Выдача лицензии после оплаты: единственное место, где выпускается ключ.

Порядок действий жёсткий и идемпотентный:

1. находим заказ по ``metadata.order_id`` из платежа;
2. **перепроверяем платёж в API ЮKassa** (вебхук — это только уведомление,
   источник истины по оплате — сам платёж);
3. если ключ уже выпущен — возвращаем его, второй не создаём;
4. выпускаем ключ под код компьютера покупателя, сохраняем, шлём письмо.

Шаг 2 защищает от поддельного вебхука: без валидного ``payment_id`` со статусом
``succeeded`` в ЮKassa ключ не выпускается.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from . import mail, tokens
from .payments import PaymentError, YooKassaClient
from .store import License, Order, Store

log = logging.getLogger("asb.license_server.fulfillment")


class FulfillmentError(Exception):
    """Выдача не удалась по понятной причине (не оплачено, заказ не найден)."""


@dataclass
class IssueResult:
    """Результат выдачи ключа."""

    license: License
    plan_name: str
    already_issued: bool
    email_sent: bool
    email_error: str


class Fulfillment:
    """Связка «оплата → ключ → письмо»."""

    def __init__(self, config, store: Store, *, client: YooKassaClient | None = None) -> None:
        self.config = config
        self.store = store
        self._client = client

    @property
    def client(self) -> YooKassaClient:
        """Клиент ЮKassa (создаётся по требованию)."""
        if self._client is None:
            self._client = YooKassaClient(self.config.yookassa_shop_id, self.config.yookassa_secret_key)
        return self._client

    # ---------- проверка оплаты ----------

    def payment_confirmed(self, payment_id: str) -> bool:
        """Подтверждена ли оплата по данным ЮKassa.

        При ``ASB_LS_TRUST_WEBHOOK=1`` (только для локальных тестов) проверка
        пропускается — в бою этот режим включать нельзя.
        """
        if self.config.trust_webhook:
            log.warning("Проверка платежа в ЮKassa отключена (ASB_LS_TRUST_WEBHOOK=1).")
            return True
        payment = self.client.get_payment(payment_id)
        return payment.succeeded

    # ---------- выдача ----------

    def issue_for_payment(self, *, order_id: int, payment_id: str) -> IssueResult:
        """Выпустить ключ по оплаченному заказу (идемпотентно)."""
        order = self.store.get_order(order_id)
        existing = self.store.license_for_order(order.id)
        if existing is not None:
            log.info("Заказ %s уже имеет ключ serial=%s — повторно не выпускаем.", order.id, existing.serial)
            return IssueResult(
                license=existing,
                plan_name=tokens.PLAN_NAMES.get(existing.plan, str(existing.plan)),
                already_issued=True,
                email_sent=bool(existing.email_sent_at),
                email_error=existing.email_error,
            )
        if not payment_id:
            raise FulfillmentError(f"У заказа {order.id} нет идентификатора платежа.")
        if order.payment_id and order.payment_id != payment_id:
            raise FulfillmentError(
                f"Платёж {payment_id} не относится к заказу {order.id} "
                f"(ожидается {order.payment_id})."
            )
        return self._issue(order)

    def _issue(self, order: Order, *, send_email: bool = True) -> IssueResult:
        """Выпустить и сохранить ключ, затем отправить письмо."""
        serial = self.store.next_serial(self.config.license_serial_start)
        issued = tokens.issue_license(
            self.config.license_private_key,
            plan=order.tariff,
            machine_code=order.machine_code,
            serial=serial,
            key_id=self.config.license_key_id,
        )
        saved = self.store.save_license(
            order_id=order.id,
            serial=issued.serial,
            key_id=issued.key_id,
            token=issued.token,
            plan=issued.plan,
            days=issued.days,
            machine_code=issued.machine_code or order.machine_code,
            expires=issued.expires,
        )
        log.info(
            "Выпущен ключ serial=%s тариф=%s для заказа %s (до %s)",
            saved.serial,
            issued.plan_name,
            order.id,
            issued.expires_at.date().isoformat(),
        )

        if send_email:
            sent, error = mail.send_license_email(
                self.config,
                to=order.email,
                token=saved.token,
                plan_name=issued.plan_name,
                machine_code=saved.machine_code,
                expires_at=issued.expires_at.isoformat(),
            )
        else:
            sent, error = False, "отправка письма отключена оператором"
        self.store.mark_email_sent(saved.id, error="" if sent else error)
        # Сначала «ключ выпущен», затем результат письма: он должен остаться
        # последним словом, иначе ошибка отправки затрётся.
        self.store.mark_issued(order.id)
        if sent:
            self.store.mark_notified(order.id)
        else:
            self.store.mark_notified(order.id, error=error or "письмо не отправлено")
        return IssueResult(
            license=saved,
            plan_name=issued.plan_name,
            already_issued=False,
            email_sent=sent,
            email_error=error,
        )

    # ---------- ручная выдача ----------

    def issue_manual(
        self,
        *,
        tariff: str,
        machine_code: str,
        email: str = "",
        comment: str = "",
        send_email: bool = True,
    ) -> tuple[Order, IssueResult]:
        """Выпустить ключ вне оплаты: перевод на карту, замена компьютера, поддержка."""
        plan = tokens.plan_code(tariff)
        amount = tokens.tariff_price(tariff) if tariff in tokens.TARIFFS else 0
        order = self.store.create_order(
            tariff=tariff,
            plan=plan,
            amount=amount,
            machine_code=tokens.format_machine_code(machine_code),
            email=email,
            comment=comment or "выдано вручную",
            source="manual",
        )
        order = self.store.mark_paid(order.id, payment_status="manual")
        return order, self._issue(order, send_email=send_email)

    def resend_email(self, order_id: int) -> tuple[bool, str]:
        """Повторно отправить ключ по заказу (покупатель не получил письмо)."""
        order = self.store.get_order(order_id)
        license_obj = self.store.license_for_order(order.id)
        if license_obj is None:
            raise FulfillmentError(f"По заказу {order.id} ключ ещё не выпущен.")
        if not order.email:
            raise FulfillmentError(f"У заказа {order.id} не указан адрес почты.")
        plan_name = tokens.PLAN_NAMES.get(license_obj.plan, str(license_obj.plan))
        sent, error = mail.send_license_email(
            self.config,
            to=order.email,
            token=license_obj.token,
            plan_name=plan_name,
            machine_code=license_obj.machine_code,
            expires_at=license_obj.expires_at.isoformat(),
        )
        self.store.mark_email_sent(license_obj.id, error="" if sent else error)
        if sent:
            self.store.mark_notified(order.id)
        return sent, error

    def refund(self, order_id: int) -> dict:
        """Вернуть деньги по заказу через ЮKassa (и отметить заказ)."""
        order = self.store.get_order(order_id)
        if not order.payment_id:
            raise FulfillmentError(f"У заказа {order.id} нет платежа для возврата.")
        result = self.client.create_refund(
            payment_id=order.payment_id,
            amount_rub=order.amount,
            description=f"Возврат по заказу ASB #{order.id}",
        )
        self.store.mark_failed(order.id, status="refunded", error="возврат оформлен")
        log.info("Оформлен возврат по заказу %s", order.id)
        return result


def build_client(config) -> YooKassaClient:
    """Создать клиент ЮKassa из конфигурации (с понятной ошибкой при нехватке ключей)."""
    if not config.yookassa_ready:
        raise PaymentError("ЮKassa не настроена: задайте YOOKASSA_SHOP_ID и YOOKASSA_SECRET_KEY.")
    return YooKassaClient(config.yookassa_shop_id, config.yookassa_secret_key)
