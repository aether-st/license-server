# Код на русском: кириллица в строках и докстрингах не является «неоднозначными» символами.
# ruff: noqa: RUF001, RUF002, RUF003, RUF100
"""Письмо покупателю с лицензионным ключом.

Почта необязательна: если SMTP не настроен, ключ всё равно выпускается и лежит
в админке — оператор отправит его вручную. Отправка никогда не роняет выдачу
ключа: ошибка почты записывается в базу рядом с ключом.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from . import tokens

log = logging.getLogger("asb.license_server.mail")


def license_email_text(
    *,
    token: str,
    plan_name: str,
    machine_code: str,
    expires_at: str,
    support_email: str = "",
    support_telegram: str = "",
) -> str:
    """Текст письма с ключом (плоский текст — его читают с телефона)."""
    contacts = []
    if support_email:
        contacts.append(f"почта: {support_email}")
    if support_telegram:
        contacts.append(f"Telegram: {support_telegram}")
    contacts_line = ("\nЕсли что-то не получится — напишите: " + ", ".join(contacts)) if contacts else ""

    return (
        "Спасибо за покупку ASB!\n\n"
        f"Ваш тариф: {plan_name}\n"
        f"Ключ действует до: {expires_at} (UTC)\n"
        f"Код компьютера: {machine_code}\n\n"
        "Ваш лицензионный ключ (скопируйте целиком, одной строкой):\n\n"
        f"{token}\n\n"
        "Как активировать:\n"
        "1. Откройте ASB — появится экран активации.\n"
        "2. Вставьте ключ в поле «У меня уже есть лицензионный ключ».\n"
        "3. Нажмите «Активировать». Интернет для активации не нужен.\n\n"
        "Ключ привязан к вашему компьютеру. Если будете менять компьютер или "
        "переустанавливать систему — напишите нам, выпустим новый ключ."
        f"{contacts_line}\n\n"
        "— Aether Studio, aetherst.ru\n"
    )


def send_license_email(
    config,
    *,
    to: str,
    token: str,
    plan_name: str,
    machine_code: str,
    expires_at: str,
) -> tuple[bool, str]:
    """Отправить ключ письмом. Возвращает ``(отправлено, текст_ошибки)``."""
    if not to:
        return False, "адрес покупателя не указан"
    if not config.mail_ready:
        return False, "SMTP не настроен"

    message = EmailMessage()
    message["Subject"] = f"ASB — ваш лицензионный ключ ({plan_name})"
    message["From"] = config.mail_from
    message["To"] = to
    if config.mail_bcc:
        message["Bcc"] = config.mail_bcc
    message.set_content(
        license_email_text(
            token=token,
            plan_name=plan_name,
            machine_code=machine_code,
            expires_at=expires_at,
            support_email=config.support_email,
            support_telegram=config.support_telegram,
        )
    )

    try:
        context = ssl.create_default_context()
        if int(config.smtp_port) == 465:
            with smtplib.SMTP_SSL(config.smtp_host, int(config.smtp_port), timeout=20, context=context) as server:
                if config.smtp_user:
                    server.login(config.smtp_user, config.smtp_password)
                server.send_message(message)
        else:
            with smtplib.SMTP(config.smtp_host, int(config.smtp_port), timeout=20) as server:
                server.starttls(context=context)
                if config.smtp_user:
                    server.login(config.smtp_user, config.smtp_password)
                server.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        log.warning("Не удалось отправить ключ на %s: %s", to, exc)
        return False, str(exc)
    log.info("Ключ отправлен покупателю %s", to)
    return True, ""


def plans_line() -> str:
    """Строка со всеми тарифами — используется в ответах диагностики."""
    parts = []
    for _code, (name, price, days) in tokens.TARIFFS.items():
        parts.append(f"{name} — {price} ₽ ({days} дн.)")
    return "; ".join(parts)
