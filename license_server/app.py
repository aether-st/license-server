# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""HTTP-сервис выдачи лицензий ASB: витрина, оплата ЮKassa, выдача ключей, админка.

Публичные адреса:

* ``GET  /``                  — витрина с тарифами и покупкой;
* ``POST /api/invoice``       — создать счёт на оплату для кода компьютера;
* ``GET  /api/order/<id>``    — статус заказа (страница возврата после оплаты);
* ``POST /webhook/yookassa``  — уведомление ЮKassa об оплате → выпуск ключа;
* ``GET  /api/tariffs``       — тарифы (используется лендингом).

Админка (заголовок ``X-Admin-Token`` или cookie после входа):

* ``GET  /admin``                     — заказы, суммы, выпущенные ключи;
* ``POST /api/admin/login``           — вход по токену;
* ``POST /api/admin/issue``           — выдать ключ вручную (перевод, поддержка);
* ``POST /api/admin/orders/<id>/resend`` — повторно отправить письмо с ключом;
* ``POST /api/admin/orders/<id>/refund`` — оформить возврат;
* ``GET  /api/admin/orders/<id>/key`` — показать ключ оператору.

Приватный мастер-ключ лицензий читается только из окружения и в ответах не
появляется.
"""

from __future__ import annotations

import hmac
import logging
from pathlib import Path

from flask import Flask, Response, jsonify, request

from . import mail, tokens
from .config import Config, load_config
from .fulfillment import Fulfillment, FulfillmentError
from .payments import PaymentError
from .store import Store

log = logging.getLogger("asb.license_server")

ADMIN_COOKIE = "asb_ls_admin"
MAX_BODY_BYTES = 64 * 1024


def create_app(config: Config | None = None, *, store: Store | None = None) -> Flask:
    """Собрать приложение. Конфигурацию и хранилище можно подменить в тестах."""
    config = config or load_config()
    store = store or Store(config.db_path)
    fulfillment = Fulfillment(config, store)

    app = Flask(__name__)
    app.config["ASB_LS"] = config
    app.config["ASB_LS_STORE"] = store
    app.config["ASB_LS_FULFILLMENT"] = fulfillment
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )

    # ---------- публичное ----------

    @app.get("/api/tariffs")
    def api_tariffs():
        """Тарифы витрины."""
        return jsonify(
            {
                "tariffs": [
                    {"code": code, "name": name, "price": price, "days": days}
                    for code, (name, price, days) in tokens.TARIFFS.items()
                ],
                "plans": mail.plans_line(),
            }
        )

    @app.get("/api/health")
    def api_health():
        """Состояние сервиса: что настроено, что нет (без секретов)."""
        return jsonify(
            {
                "ok": True,
                "yookassa": config.yookassa_ready,
                "mail": config.mail_ready,
                "issues": config.check(),
                "stats": store.stats(),
            }
        )

    @app.post("/api/invoice")
    def api_invoice():
        """Создать счёт: тариф + код компьютера → ссылка на оплату.

        Код компьютера обязателен: ключ выпускается привязанным к нему, поэтому
        покупатель копирует код с экрана активации ASB до оплаты.
        """
        payload = request.get_json(silent=True) or {}
        tariff = str(payload.get("tariff") or "month").strip()
        if tariff not in tokens.TARIFFS:
            return jsonify({"error": f"Неизвестный тариф: {tariff}"}), 400
        try:
            machine_code = tokens.format_machine_code(str(payload.get("machine_code") or ""))
        except tokens.LicenseError as exc:
            return jsonify({"error": str(exc)}), 400

        email = str(payload.get("email") or "").strip()[:200]
        if email and ("@" not in email or " " in email):
            return jsonify({"error": "Похоже, адрес почты указан с ошибкой."}), 400
        comment = str(payload.get("comment") or "").strip()[:500]
        if not config.yookassa_ready:
            return jsonify({"error": "Оплата временно недоступна. Напишите нам — выставим счёт."}), 503

        plan = tokens.plan_code(tariff)
        amount = tokens.tariff_price(tariff)
        existing = _reusable_order(store, tariff, machine_code)
        if existing is not None:
            return jsonify({"ok": True, "order_id": existing.id, "payment_url": existing.payment_url,
                            "amount": existing.amount, "reused": True})

        order = store.create_order(
            tariff=tariff,
            plan=plan,
            amount=amount,
            machine_code=machine_code,
            email=email,
            comment=comment,
            source="site",
        )
        try:
            payment = fulfillment.client.create_payment(
                amount_rub=amount,
                description=f"ASB — лицензия {tokens.TARIFFS[tariff][0]}",
                return_url=_return_url(config, order.id),
                metadata={"order_id": str(order.id), "tariff": tariff, "machine_code": machine_code},
            )
        except PaymentError as exc:
            store.mark_failed(order.id, error=str(exc))
            log.error("Не удалось создать платёж для заказа %s: %s", order.id, exc)
            return jsonify({"error": "Не удалось создать платёж. Попробуйте ещё раз."}), 502

        store.attach_payment(order.id, payment_id=payment.id, payment_url=payment.confirmation_url,
                             status=payment.status)
        return jsonify(
            {
                "ok": True,
                "order_id": order.id,
                "payment_url": payment.confirmation_url,
                "amount": amount,
                "reused": False,
            }
        )

    @app.get("/api/order/<int:order_id>")
    def api_order(order_id: int):
        """Статус заказа для страницы возврата: отдаём ключ, если он уже выпущен."""
        try:
            order = store.get_order(order_id)
        except KeyError:
            return jsonify({"error": "Заказ не найден"}), 404
        license_obj = store.license_for_order(order.id)
        response = {
            "order_id": order.id,
            "status": order.status,
            "tariff": order.tariff,
            "plan": tokens.PLAN_NAMES.get(order.plan, str(order.plan)),
            "amount": order.amount,
            "machine_code": order.machine_code,
            "created_at": order.created_at,
        }
        if license_obj is not None:
            response["key"] = license_obj.token
            response["expires_at"] = license_obj.expires_at.isoformat()
        return jsonify(response)

    @app.post("/webhook/yookassa")
    def webhook_yookassa():
        """Уведомление ЮKassa: подтверждаем оплату и выпускаем ключ."""
        payload = request.get_json(silent=True) or {}
        event = str(payload.get("event") or "")
        obj = payload.get("object") or {}
        payment_id = str(obj.get("id") or "")
        metadata = obj.get("metadata") or {}
        order_id_raw = metadata.get("order_id")

        if event != "payment.succeeded" or not payment_id:
            return jsonify({"ok": True, "ignored": event or "unknown"})

        order = None
        if order_id_raw is not None:
            try:
                order = store.get_order(int(order_id_raw))
            except (KeyError, TypeError, ValueError):
                order = None
        if order is None:
            order = store.find_order_by_payment(payment_id)
        if order is None:
            log.warning("Вебхук по неизвестному платежу %s", payment_id)
            return jsonify({"ok": True, "ignored": "unknown payment"})

        try:
            if not fulfillment.payment_confirmed(payment_id):
                store.mark_failed(order.id, status="failed", error="платёж не подтверждён ЮKassa")
                return jsonify({"ok": True, "ignored": "payment not confirmed"})
            # ЮKassa повторяет уведомления, поэтому «оплачен» ставим только пока
            # ключ не выпущен: иначе повторный вебхук откатил бы статус issued.
            if not store.license_for_order(order.id):
                store.mark_paid(order.id)
            result = fulfillment.issue_for_payment(order_id=order.id, payment_id=payment_id)
        except (PaymentError, FulfillmentError, tokens.LicenseError) as exc:
            store.mark_failed(order.id, status="paid", error=str(exc))
            log.error("Выдача ключа по заказу %s не удалась: %s", order.id, exc)
            # 500 заставит ЮKassa повторить уведомление — ключ выпустится позже.
            return jsonify({"ok": False, "error": "выдача отложена"}), 500

        return jsonify(
            {
                "ok": True,
                "order_id": order.id,
                "already_issued": result.already_issued,
                "email_sent": result.email_sent,
            }
        )

    # ---------- админка ----------

    @app.get("/thanks")
    @app.get("/thanks.html")
    def thanks():
        """Страница после оплаты (указана в return_url ЮKassa)."""
        return Response(_thanks_page(), mimetype="text/html; charset=utf-8")

    @app.get("/admin")
    def admin_page():
        """Админка: если токен не предъявлен — форма входа."""
        if not _admin_authorized(config, request):
            return Response(_admin_login_page(), mimetype="text/html; charset=utf-8")
        return Response(_admin_page(), mimetype="text/html; charset=utf-8")

    @app.post("/api/admin/login")
    def api_admin_login():
        """Вход в админку по токену; токен кладём в httpOnly-cookie."""
        payload = request.get_json(silent=True) or {}
        token = str(payload.get("token") or "")
        if not _token_ok(config, token):
            return jsonify({"error": "Неверный токен"}), 401
        response = jsonify({"ok": True})
        response.set_cookie(ADMIN_COOKIE, token, httponly=True, samesite="Lax", secure=False, max_age=8 * 3600)
        return response

    @app.get("/api/admin/orders")
    def api_admin_orders():
        """Заказы для админки."""
        if not _admin_authorized(config, request):
            return jsonify({"error": "Требуется вход"}), 401
        orders = store.list_orders(
            status=request.args.get("status", ""),
            search=request.args.get("search", ""),
            limit=int(request.args.get("limit", 100) or 100),
        )
        licenses = {item.order_id: item for item in store.list_licenses(limit=200)}
        return jsonify(
            {
                "stats": store.stats(),
                "orders": [
                    {
                        "id": order.id,
                        "status": order.status,
                        "tariff": order.tariff,
                        "plan": tokens.PLAN_NAMES.get(order.plan, str(order.plan)),
                        "amount": order.amount,
                        "machine_code": order.machine_code,
                        "email": order.email,
                        "comment": order.comment,
                        "payment_id": order.payment_id,
                        "source": order.source,
                        "created_at": order.created_at,
                        "paid_at": order.paid_at,
                        "issued_at": order.issued_at,
                        "notified_at": order.notified_at,
                        "last_error": order.last_error,
                        "serial": licenses[order.id].serial if order.id in licenses else None,
                        "expires_at": licenses[order.id].expires_at.isoformat()
                        if order.id in licenses
                        else None,
                    }
                    for order in orders
                ],
            }
        )

    @app.get("/api/admin/orders/<int:order_id>/key")
    def api_admin_key(order_id: int):
        """Показать ключ заказа (для ручной отправки клиенту)."""
        if not _admin_authorized(config, request):
            return jsonify({"error": "Требуется вход"}), 401
        license_obj = store.license_for_order(order_id)
        if license_obj is None:
            return jsonify({"error": "Ключ ещё не выпущен"}), 404
        return jsonify({"token": license_obj.token, "serial": license_obj.serial,
                        "expires_at": license_obj.expires_at.isoformat()})

    @app.post("/api/admin/issue")
    def api_admin_issue():
        """Выдать ключ вручную: перевод на карту, замена компьютера, поддержка."""
        if not _admin_authorized(config, request):
            return jsonify({"error": "Требуется вход"}), 401
        payload = request.get_json(silent=True) or {}
        tariff = str(payload.get("tariff") or "").strip()
        machine_code = str(payload.get("machine_code") or "").strip()
        if tariff not in tokens.TARIFFS:
            return jsonify({"error": f"Неизвестный тариф: {tariff}"}), 400
        try:
            order, result = fulfillment.issue_manual(
                tariff=tariff,
                machine_code=machine_code,
                email=str(payload.get("email") or "").strip()[:200],
                comment=str(payload.get("comment") or "").strip()[:500],
                send_email=bool(payload.get("send_email", True)),
            )
        except tokens.LicenseError as exc:
            return jsonify({"error": str(exc)}), 400
        except FulfillmentError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(
            {
                "ok": True,
                "order_id": order.id,
                "serial": result.license.serial,
                "key": result.license.token,
                "plan": result.plan_name,
                "expires_at": result.license.expires_at.isoformat(),
                "email_sent": result.email_sent,
                "email_error": result.email_error,
            }
        )

    @app.post("/api/admin/orders/<int:order_id>/resend")
    def api_admin_resend(order_id: int):
        """Повторно отправить письмо с ключом."""
        if not _admin_authorized(config, request):
            return jsonify({"error": "Требуется вход"}), 401
        try:
            sent, error = fulfillment.resend_email(order_id)
        except FulfillmentError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": sent, "error": error})

    @app.post("/api/admin/orders/<int:order_id>/refund")
    def api_admin_refund(order_id: int):
        """Оформить возврат по заказу."""
        if not _admin_authorized(config, request):
            return jsonify({"error": "Требуется вход"}), 401
        try:
            result = fulfillment.refund(order_id)
        except (FulfillmentError, PaymentError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True, "refund": result})

    @app.errorhandler(404)
    def not_found(_error):
        """Единый ответ на неизвестный путь: API — JSON, остальное — витрина."""
        if request.path.startswith("/api/"):
            return jsonify({"error": "Не найдено"}), 404
        if request.path.startswith("/static/"):
            return jsonify({"error": "Файл не найден"}), 404
        return Response(_landing_page(), mimetype="text/html; charset=utf-8", status=200)

    @app.errorhandler(500)
    def server_error(error):  # pragma: no cover - сюда попадают непредвиденные сбои
        """Не отдавать наружу трассировку."""
        log.exception("Внутренняя ошибка: %s", error)
        return jsonify({"error": "Внутренняя ошибка сервиса"}), 500

    return app


# ---------- вспомогательное ----------


def _reusable_order(store: Store, tariff: str, machine_code: str):
    """Найти свежий неоплаченный заказ на тот же тариф и компьютер.

    Нужно, чтобы двойной клик по кнопке «Оплатить» не создавал второй платёж.
    """
    for order in store.list_orders(limit=50):
        if order.tariff != tariff or order.machine_code != machine_code:
            continue
        if order.is_open and order.payment_url:
            return order
    return None


def _return_url(config: Config, order_id: int) -> str:
    """Куда вернуть покупателя после оплаты."""
    if config.return_url:
        return config.return_url.format(order_id=order_id)
    return f"https://aetherst.ru/asb/thanks/?order={order_id}"


def _token_ok(config: Config, token: str) -> bool:
    """Сравнить токен админки в постоянном времени."""
    if not config.admin_token or not token:
        return False
    return hmac.compare_digest(config.admin_token, token)


def _admin_authorized(config: Config, req) -> bool:
    """Проверить доступ оператора: заголовок или cookie с токеном."""
    if not config.admin_token:
        return False
    header = req.headers.get("X-Admin-Token", "")
    if _token_ok(config, header):
        return True
    return _token_ok(config, req.cookies.get(ADMIN_COOKIE, ""))


def _landing_page() -> str:
    """Витрина: собирает код компьютера, отправляет на /api/invoice."""
    path = Path(__file__).with_name("static") / "index.html"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return "<h1>ASB</h1><p>Витрина не найдена. Проверьте установку пакета.</p>"


def _thanks_page() -> str:
    """Страница после оплаты: показывает ключ, как только он выпущен."""
    path = Path(__file__).with_name("static") / "thanks.html"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:  # pragma: no cover - файл поставляется вместе с пакетом
        return "<h1>Оплата получена</h1><p>Ключ придёт вам на почту.</p>"


def _read_static(name: str, fallback: str) -> str:
    """Прочитать HTML-файл рядом с пакетом (или вернуть заглушку)."""
    path = Path(__file__).with_name("static") / name
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return fallback


def _admin_login_page() -> str:
    """Простая форма входа оператора."""
    return _read_static("admin-login.html", "<h1>Вход оператора</h1>")


def _admin_page() -> str:
    """Админка одной страницей: заказы, ручная выдача, ключи и письма."""
    return _read_static("admin.html", "<h1>Админка недоступна</h1>")
