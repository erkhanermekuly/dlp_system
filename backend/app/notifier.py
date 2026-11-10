"""Optional e-mail delivery of incident warnings (Notification Service, specification 4.2).

Disabled unless DLP_SMTP_HOST is set. Messages carry only what an analyst needs to open the incident:
number, rule name, severity, computer and department. No file names, paths or document content.
Delivery runs on a background thread so event intake never waits for the mail server.
"""

import logging
import os
import queue
import smtplib
import ssl
import threading
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
LABEL = {"low": "Низкий", "medium": "Средний", "high": "Высокий", "critical": "Критический"}
log = logging.getLogger("dlp.notifier")
_queue: queue.Queue = queue.Queue(maxsize=1000)
_state = {"sent": 0, "failed": 0, "dropped": 0, "last_error": "", "last_sent_at": None}
_worker: threading.Thread | None = None
_lock = threading.Lock()


def configuration():
    password = os.getenv("DLP_SMTP_PASSWORD", "")
    if not password and os.getenv("DLP_SMTP_PASSWORD_FILE"):
        password = Path(os.environ["DLP_SMTP_PASSWORD_FILE"]).read_text().strip()
    minimum = os.getenv("DLP_SMTP_MIN_SEVERITY", "high").lower()
    return {
        "host": os.getenv("DLP_SMTP_HOST", "").strip(),
        "port": int(os.getenv("DLP_SMTP_PORT", "587")),
        "sender": os.getenv("DLP_SMTP_FROM", "").strip(),
        "recipients": [a.strip() for a in os.getenv("DLP_SMTP_TO", "").split(",") if a.strip()],
        "username": os.getenv("DLP_SMTP_USERNAME", "").strip(),
        "password": password,
        "starttls": os.getenv("DLP_SMTP_STARTTLS", "true").lower() == "true",
        "minimum": minimum if minimum in RANK else "high",
        "console_url": os.getenv("DLP_PUBLIC_URL", "").rstrip("/"),
    }


def enabled(config=None):
    config = config or configuration()
    return bool(config["host"] and config["sender"] and config["recipients"])


def status():
    config = configuration()
    return {
        "enabled": enabled(config),
        "minimum_severity": config["minimum"],
        "recipients": len(config["recipients"]),
        "starttls": config["starttls"],
        "queued": _queue.qsize(),
    } | dict(_state)


def compose(config, incident):
    message = EmailMessage()
    message["From"] = config["sender"]
    message["To"] = ", ".join(config["recipients"])
    message["Subject"] = (
        f"[DLP] {LABEL.get(incident['severity'], incident['severity'])}: {incident['number']} — {incident['title']}"[
            :200
        ]
    )
    lines = [
        f"Инцидент {incident['number']}",
        f"Политика: {incident['title']}",
        f"Критичность: {LABEL.get(incident['severity'], incident['severity'])}",
        f"Компьютер: {incident['hostname']}",
        f"Подразделение: {incident['department']}",
        f"Зарегистрирован (UTC): {incident['created_at']}",
        "",
        "Срабатывание правила требует проверки и не подтверждает утечку.",
    ]
    if config["console_url"]:
        lines.append("Откройте центр инцидентов: " + config["console_url"])
    message.set_content("\n".join(lines))
    return message


def deliver(config, message):
    with smtplib.SMTP(config["host"], config["port"], timeout=15) as server:
        server.ehlo()
        if config["starttls"]:
            server.starttls(context=ssl.create_default_context())
            server.ehlo()
        if config["username"]:
            server.login(config["username"], config["password"])
        server.send_message(message)


def _run():
    while True:
        incident = _queue.get()
        try:
            config = configuration()
            if enabled(config):
                deliver(config, compose(config, incident))
                _state["sent"] += 1
                _state["last_sent_at"] = datetime.now(timezone.utc).isoformat()
                _state["last_error"] = ""
        except Exception as error:  # the mail server is external: record the failure, keep serving
            _state["failed"] += 1
            _state["last_error"] = type(error).__name__
            log.warning("Incident e-mail was not delivered (%s)", type(error).__name__)
        finally:
            _queue.task_done()


def notify(incident):
    """Queue a warning for a newly opened incident. Returns True when it was queued."""
    global _worker
    config = configuration()
    if not enabled(config) or RANK.get(incident.get("severity"), 0) < RANK[config["minimum"]]:
        return False
    with _lock:
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_run, name="dlp-mail", daemon=True)
            _worker.start()
    try:
        _queue.put_nowait(incident)
        return True
    except queue.Full:
        _state["dropped"] += 1
        return False


def wait_idle(timeout=5.0):
    """Test helper: block until queued messages were processed."""
    deadline = datetime.now(timezone.utc).timestamp() + timeout
    while _queue.unfinished_tasks and datetime.now(timezone.utc).timestamp() < deadline:
        threading.Event().wait(0.05)
    return _queue.unfinished_tasks == 0
