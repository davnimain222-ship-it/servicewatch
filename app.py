import asyncio, os, socket, ssl, sqlite3, time, json, logging
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import RotatingFileHandler
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, urlsplit, urlunsplit, parse_qsl, urlencode

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from dns_utils import query_dns_server, parse_dns_response
from notification_delivery import deliver_outbox as _deliver_outbox
from http_diagnostics import diagnose_url, diagnose_api, API_PROVIDERS, certificate_days, validate_http_url

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DB_PATH", os.path.join(BASE_DIR, "servicewatch.db"))
DEFAULTS = {
    "interval": max(5, int(os.getenv("CHECK_INTERVAL", "15"))),
    "timeout": max(1, float(os.getenv("REQUEST_TIMEOUT", "5"))),
    "slow_threshold_ms": max(100, int(os.getenv("SLOW_THRESHOLD_MS", "1500"))),
    "concurrency": max(1, int(os.getenv("MAX_CONCURRENCY", "100"))),
    "telegram_enabled": 0, "telegram_bot_token": "", "telegram_username": "", "telegram_usernames": "", "telegram_chat_id": "", "telegram_chat_ids": "", "telegram_user_chats": "", "telegram_update_offset": 0,
    "alert_after_minutes": 5, "notify_recovery": 1
}
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format=LOG_FORMAT)
logger = logging.getLogger("servicewatch")
_DPAPI_WARNING_EMITTED = False
if not any(getattr(handler, "_servicewatch_file", False) for handler in logger.handlers):
    try:
        file_handler = RotatingFileHandler(
            os.path.join(BASE_DIR, "servicewatch.log"), maxBytes=2 * 1024 * 1024,
            backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        file_handler._servicewatch_file = True
        logger.addHandler(file_handler)
    except OSError as exc:
        logger.warning("File logging is unavailable (%s)", type(exc).__name__)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
TARGET_LOCKS = {}
TARGET_LOCK_USERS = {}
TARGET_LOCKS_GUARD = asyncio.Lock()
# The executor has the same upper bound as the UI's maximum concurrency.
# Per-target scheduling applies a dynamic limit before submitting blocking work.
CHECK_EXECUTOR = ThreadPoolExecutor(max_workers=300, thread_name_prefix="servicewatch-check")


class DynamicLimiter:
    def __init__(self, limit=100):
        self.limit = max(1, min(300, int(limit)))
        self.active = 0
        self.condition = asyncio.Condition()

    async def set_limit(self, value):
        async with self.condition:
            self.limit = max(1, min(300, int(value)))
            self.condition.notify_all()

    async def __aenter__(self):
        async with self.condition:
            await self.condition.wait_for(lambda: self.active < self.limit)
            self.active += 1
        return self

    async def __aexit__(self, *_):
        async with self.condition:
            self.active -= 1
            self.condition.notify_all()


CHECK_LIMITER = DynamicLimiter(DEFAULTS["concurrency"])


async def run_blocking(func, *args):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(CHECK_EXECUTOR, lambda: func(*args))


def safe_url_for_notification(value):
    """Remove userinfo and redact likely secrets from URL query parameters."""
    try:
        parts = urlsplit(str(value or ""))
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parts.port:
            host = f"{host}:{parts.port}"
        sensitive = ("token", "key", "password", "passwd", "secret", "auth", "credential", "signature", "api_key", "access_token")
        query = [(key, "[REDACTED]" if any(term in key.lower() for term in sensitive) else val)
                 for key, val in parse_qsl(parts.query, keep_blank_values=True)]
        return urlunsplit((parts.scheme, host, parts.path, urlencode(query, safe="[]"), ""))
    except Exception:
        return "[URL скрыт]"

def _dpapi_transform(value: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]
    source_buffer = ctypes.create_string_buffer(value)
    source = DATA_BLOB(len(value), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_byte)))
    output = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_ptr = ctypes.POINTER(DATA_BLOB)
    if protect:
        crypt32.CryptProtectData.argtypes = [blob_ptr, wintypes.LPCWSTR, blob_ptr, wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, blob_ptr]
        crypt32.CryptProtectData.restype = wintypes.BOOL
    else:
        crypt32.CryptUnprotectData.argtypes = [blob_ptr, ctypes.POINTER(wintypes.LPWSTR), blob_ptr, wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, blob_ptr]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(source), "ServiceWatch", None, None, None, 1, ctypes.byref(output))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(output))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel32.LocalFree(output.pbData)


def protect_secret(value):
    value = str(value or "")
    if not value or value.startswith("dpapi:v1:"):
        return value
    if os.name == "nt":
        import base64
        return "dpapi:v1:" + base64.b64encode(_dpapi_transform(value.encode("utf-8"), True)).decode("ascii")
    return value


def reveal_secret(value):
    value = str(value or "")
    if not value.startswith("dpapi:v1:"):
        return value
    if os.name != "nt":
        raise RuntimeError("Этот секрет защищён Windows DPAPI и доступен только в исходной учётной записи Windows")
    import base64
    return _dpapi_transform(base64.b64decode(value.split(":", 2)[2]), False).decode("utf-8")


@contextmanager
def connect():
    """Open a configured SQLite connection and always close it on exit."""
    c = sqlite3.connect(DB_PATH, timeout=30)
    try:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=30000")
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def init_db():
    with connect() as setup:
        setup.execute("PRAGMA journal_mode=WAL")
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS targets(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, interval INTEGER, timeout REAL,
            slow_threshold_ms INTEGER, outage_since TEXT, alert_sent INTEGER NOT NULL DEFAULT 0,
            last_status TEXT, last_response_ms REAL, last_ssl_days INTEGER, last_checked_at TEXT, diagnostics_json TEXT DEFAULT '[]',
            check_type TEXT NOT NULL DEFAULT 'url', dns_https INTEGER NOT NULL DEFAULT 0,
            api_key TEXT NOT NULL DEFAULT '', api_provider TEXT NOT NULL DEFAULT 'custom', alert_after_minutes INTEGER, dns_query TEXT NOT NULL DEFAULT 'example.com')""")
        c.execute("""CREATE TABLE IF NOT EXISTS checks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL,
            checked_at TEXT NOT NULL, status TEXT NOT NULL, status_code INTEGER,
            response_ms REAL, error TEXT, ssl_days INTEGER)""")
        c.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        c.execute("""CREATE TABLE IF NOT EXISTS notification_outbox(
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, event_key TEXT NOT NULL,
            message TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'PENDING',
            attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL,
            last_error TEXT, created_at TEXT NOT NULL, sent_at TEXT,
            delivered_recipients TEXT NOT NULL DEFAULT '[]',
            UNIQUE(target_id,event_key))""")
        outbox_cols = {r["name"] for r in c.execute("PRAGMA table_info(notification_outbox)")}
        if "delivered_recipients" not in outbox_cols:
            c.execute("ALTER TABLE notification_outbox ADD COLUMN delivered_recipients TEXT NOT NULL DEFAULT '[]'")
        c.execute("CREATE INDEX IF NOT EXISTS idx_outbox_pending ON notification_outbox(state,next_attempt_at)")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(targets)")}
        for name, decl in {"interval":"INTEGER", "timeout":"REAL", "slow_threshold_ms":"INTEGER",
                           "outage_since":"TEXT", "alert_sent":"INTEGER NOT NULL DEFAULT 0",
                           "last_status":"TEXT", "last_response_ms":"REAL", "last_ssl_days":"INTEGER", "last_checked_at":"TEXT", "check_type":"TEXT NOT NULL DEFAULT 'url'", "dns_https":"INTEGER NOT NULL DEFAULT 0", "api_key":"TEXT NOT NULL DEFAULT ''", "api_provider":"TEXT NOT NULL DEFAULT 'custom'", "alert_after_minutes":"INTEGER", "dns_query":"TEXT NOT NULL DEFAULT 'example.com'"}.items():
            if name not in cols:
                c.execute(f"ALTER TABLE targets ADD COLUMN {name} {decl}")
        c.execute("""UPDATE targets SET
            last_status=(SELECT status FROM checks WHERE checks.target_id=targets.id ORDER BY id DESC LIMIT 1),
            last_response_ms=(SELECT response_ms FROM checks WHERE checks.target_id=targets.id ORDER BY id DESC LIMIT 1),
            last_ssl_days=(SELECT ssl_days FROM checks WHERE checks.target_id=targets.id ORDER BY id DESC LIMIT 1),
            last_checked_at=(SELECT checked_at FROM checks WHERE checks.target_id=targets.id ORDER BY id DESC LIMIT 1)
            WHERE last_checked_at IS NULL AND EXISTS(SELECT 1 FROM checks WHERE checks.target_id=targets.id)""")
        if "diagnostics_json" not in cols:
            c.execute("ALTER TABLE targets ADD COLUMN diagnostics_json TEXT DEFAULT '[]'")
        c.execute("CREATE INDEX IF NOT EXISTS idx_checks_target_id_id ON checks(target_id,id DESC)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_checks_checked_at ON checks(checked_at)")
        # Keep 90 days of check history and 30 days of completed outbox records.
        history_cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
        outbox_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        c.execute("DELETE FROM checks WHERE checked_at < ?", (history_cutoff,))
        c.execute("DELETE FROM notification_outbox WHERE state IN ('SENT','CANCELLED') AND COALESCE(sent_at,created_at) < ?", (outbox_cutoff,))
        for key, value in DEFAULTS.items():
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key, str(value)))
        if os.name == "nt":
            row = c.execute("SELECT value FROM settings WHERE key='telegram_bot_token'").fetchone()
            if row and row["value"] and not row["value"].startswith("dpapi:v1:"):
                c.execute("UPDATE settings SET value=? WHERE key='telegram_bot_token'", (protect_secret(row["value"]),))
            for row in c.execute("SELECT id,api_key FROM targets WHERE api_key != ''").fetchall():
                if not row["api_key"].startswith("dpapi:v1:"):
                    c.execute("UPDATE targets SET api_key=? WHERE id=?", (protect_secret(row["api_key"]), row["id"]))

def get_settings():
    with connect() as c:
        saved = {r["key"]: r["value"] for r in c.execute("SELECT key,value FROM settings")}
    result = dict(DEFAULTS)
    for k in result:
        if k in saved:
            if k in ("telegram_bot_token", "telegram_username", "telegram_usernames", "telegram_chat_id", "telegram_chat_ids", "telegram_user_chats"): result[k] = saved[k]
            elif k in ("telegram_enabled", "notify_recovery"): result[k] = int(saved[k])
            elif k == "timeout": result[k] = float(saved[k])
            else: result[k] = int(saved[k])
    global _DPAPI_WARNING_EMITTED
    try:
        result["telegram_bot_token"] = reveal_secret(result["telegram_bot_token"])
        _DPAPI_WARNING_EMITTED = False
    except Exception as exc:
        # A DPAPI failure must not stop HTTP/DNS monitoring or summary reads.
        if not _DPAPI_WARNING_EMITTED:
            logger.warning("Telegram token cannot be decrypted; notifications are unavailable (%s)", type(exc).__name__)
            _DPAPI_WARNING_EMITTED = True
        result["telegram_bot_token"] = ""
    return result

def effective_settings(target):
    global_cfg = get_settings()
    for key in ("interval", "timeout", "slow_threshold_ms"):
        if target.get(key) is not None: global_cfg[key] = target[key]
    return global_cfg

class TargetIn(BaseModel):
    name: str
    url: str
    check_type: str = "url"
    dns_https: bool = False
    dns_query: str = "example.com"
    api_key: str = ""
    api_provider: str = "custom"
    interval: int | None = None
    alert_after_minutes: int | None = None

class UIPreferencesIn(BaseModel):
    language: str = "ru"
    dashboard_layout: list[dict] = Field(default_factory=list)
    service_order: list[int] = Field(default_factory=list)
    service_sort: str = "manual"
    dashboard_background: str = "#191919"

class SettingsIn(BaseModel):
    interval: int
    timeout: float
    slow_threshold_ms: int
    concurrency: int
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_username: str = ""
    telegram_usernames: str = ""
    telegram_chat_ids: str = ""
    alert_after_minutes: int = 5
    notify_recovery: bool = True

class TargetSettingsIn(BaseModel):
    interval: int | None = None
    timeout: float | None = None
    slow_threshold_ms: int | None = None
    alert_after_minutes: int | None = None

def split_csv_values(value):
    return [part.strip() for part in str(value or "").replace(";", ",").split(",") if part.strip()]


@asynccontextmanager
async def target_lock(target_id):
    """Share a per-target lock and discard it when no caller references it."""
    key = int(target_id)
    async with TARGET_LOCKS_GUARD:
        lock = TARGET_LOCKS.setdefault(key, asyncio.Lock())
        TARGET_LOCK_USERS[key] = TARGET_LOCK_USERS.get(key, 0) + 1
    try:
        async with lock:
            yield
    finally:
        async with TARGET_LOCKS_GUARD:
            remaining = TARGET_LOCK_USERS.get(key, 1) - 1
            if remaining <= 0:
                TARGET_LOCK_USERS.pop(key, None)
                if TARGET_LOCKS.get(key) is lock and not lock.locked():
                    TARGET_LOCKS.pop(key, None)
            else:
                TARGET_LOCK_USERS[key] = remaining


async def deliver_outbox():
    await _deliver_outbox(connect, get_settings, split_csv_values, target_lock=target_lock)


async def _telegram_send_message(client, token, chat_id, text):
    response = await client.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={"chat_id": chat_id, "text": text},
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or not payload.get("ok"):
        raise RuntimeError("Telegram sendMessage вернул ok=false")
    return payload


async def telegram_poll():
    active_token = None
    offset = 0
    while True:
        cfg = get_settings()
        token = cfg["telegram_bot_token"]
        if not (cfg["telegram_enabled"] and token):
            active_token = None
            await asyncio.sleep(5)
            continue
        if token != active_token:
            # Telegram update IDs belong to a bot. Never reuse the previous
            # bot's offset after the token changes.
            active_token = token
            offset = int(cfg.get("telegram_update_offset", 0))
        try:
            async with httpx.AsyncClient(timeout=35, trust_env=True) as client:
                response = await client.get(
                    f"https://api.telegram.org/bot{token}/getUpdates",
                    params={"offset": offset, "timeout": 25, "allowed_updates": '["message"]'},
                )
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict) or not payload.get("ok"):
                    raise RuntimeError("Telegram getUpdates вернул ok=false")

                # Settings may have changed while long polling was in progress.
                latest = get_settings()
                if not latest["telegram_enabled"] or latest["telegram_bot_token"] != active_token:
                    active_token = None
                    continue
                wanted = {
                    x.lstrip("@").lower()
                    for x in split_csv_values(latest.get("telegram_usernames", ""))
                    + split_csv_values(latest.get("telegram_username", ""))
                }
                for update in payload.get("result", []):
                    next_offset = int(update["update_id"]) + 1
                    msg = update.get("message") or {}
                    sender = msg.get("from") or {}
                    chat_id = (msg.get("chat") or {}).get("id")
                    message_text = (msg.get("text") or "").strip()
                    username = (sender.get("username") or "").lower()

                    if chat_id and message_text.startswith("/start"):
                        if username in wanted:
                            with connect() as db:
                                row = db.execute("SELECT value FROM settings WHERE key='telegram_user_chats'").fetchone()
                                try:
                                    mapping = json.loads(row["value"]) if row else {}
                                except (TypeError, ValueError):
                                    mapping = {}
                                mapping[username] = str(chat_id)
                                db.execute(
                                    "INSERT INTO settings(key,value) VALUES('telegram_user_chats',?) "
                                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                    (json.dumps(mapping),),
                                )
                            await _telegram_send_message(
                                client, token, chat_id,
                                f"🟢 ServiceWatch подключён для @{username}! Вы будете получать уведомления.",
                            )
                        else:
                            await _telegram_send_message(
                                client, token, chat_id,
                                "Ваш username не найден в списке получателей ServiceWatch. Проверьте настройки и отправьте /start ещё раз.",
                            )

                    # Advance only after successful handling/reply. Failed
                    # sendMessage responses leave the update available to retry.
                    with connect() as db:
                        db.execute(
                            "INSERT INTO settings(key,value) VALUES('telegram_update_offset',?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (str(next_offset),),
                        )
                    offset = next_offset
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Do not log request URLs: Telegram bot tokens are embedded in API paths.
            logger.error("Telegram polling failed: %s", type(exc).__name__)
            await asyncio.sleep(5)

async def check(target):
    target_id = int(target["id"])
    async with target_lock(target_id):
        with connect() as db:
            fresh = db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
        if not fresh:
            return None
        target = dict(fresh)
        if not target["enabled"]:
            return "PAUSED"
        cfg = effective_settings(dict(target))
        code, error, days, elapsed = None, None, None, None
        diagnostics = []
        start = time.perf_counter()
        check_deadline = time.monotonic() + cfg["timeout"]

        def check_time_left():
            left = check_deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Истекло общее время проверки сервиса")
            return left

        if target.get("check_type") == "dns":
            resolver = target["url"].strip()
            try:
                if target.get("dns_https"):
                    parsed = validate_http_url(resolver, https_only=True)
                    def dns_probe():
                        query_name = target.get("dns_query") or "example.com"
                        response = httpx.get(resolver, params={"name": query_name, "type": "A"},
                                              headers={"accept": "application/dns-json"}, timeout=check_time_left())
                        response.raise_for_status()
                        data = response.json()
                        if data.get("Status") != 0:
                            raise RuntimeError(f"DoH вернул DNS Status={data.get('Status')}")
                        questions = data.get("Question") or []
                        if not any(str(q.get("name", "")).rstrip(".").lower() == query_name.rstrip(".").lower()
                                   and int(q.get("type", 0)) == 1 for q in questions):
                            raise RuntimeError("DoH-ответ не соответствует запрошенному домену/типу")
                        if not data.get("Answer"):
                            raise RuntimeError(f"DoH не вернул DNS-записи для {query_name}")
                        return data
                    dns_data = await asyncio.wait_for(run_blocking(dns_probe), timeout=check_time_left())
                    answers = [str(x.get("data")) for x in dns_data.get("Answer", [])]
                    diagnostics = [
                        {"name":"Интернет","ok":True,"detail":"HTTPS-запрос к DoH-резолверу выполнен"},
                        {"name":"DNS","ok":True,"detail":"DoH-резолвер ответил"},
                        {"name":"Домен → IP","ok":True,"detail":", ".join(answers)[:180]},
                        {"name":"IP-адрес","ok":True,"detail":f"Резолвер {parsed.hostname} доступен"},
                        {"name":"TCP","ok":True,"detail":"HTTPS/TCP соединение установлено"},
                        {"name":"TLS","ok":True,"detail":"TLS проверен HTTP-клиентом"},
                        {"name":"DNS-сервер","ok":True,"detail":"Получен DNS-ответ"}
                    ]
                else:
                    ip = resolver
                    if "://" in ip: raise ValueError("Для UDP DNS укажите IP-адрес DNS-сервера")
                    import ipaddress
                    ipaddress.ip_address(ip)
                    query_name = (target.get("dns_query") or "example.com").strip().rstrip(".")
                    left = check_time_left()
                    answers = await asyncio.wait_for(
                        run_blocking(query_dns_server, ip, query_name, 1, left),
                        timeout=left,
                    )
                    if not answers: raise RuntimeError("DNS-ответ без записей")
                    diagnostics = [
                        {"name":"Интернет","ok":None,"detail":"Отдельная проверка интернета для UDP DNS не выполнялась"},
                        {"name":"DNS","ok":True,"detail":"DNS-сервер ответил по UDP/53"},
                        {"name":"Домен → IP","ok":True,"detail":f"{query_name}: " + ", ".join(str(a["data"]) for a in answers)[:140]},
                        {"name":"IP-адрес","ok":True,"detail":ip},
                        {"name":"TCP","ok":None,"detail":"Для UDP DNS TCP не используется"},
                        {"name":"TLS","ok":None,"detail":"Для UDP DNS TLS не используется"},
                        {"name":"DNS-сервер","ok":True,"detail":"Ответ получен от выбранного сервера"}
                    ]
                code = 200
                elapsed = round((time.perf_counter() - start) * 1000, 2)
            except Exception as exc:
                error = f"{type(exc).__name__}: {str(exc)[:150]}"
                diagnostics = [
                    {"name":"Интернет","ok":None,"detail":"Отдельная проверка не выполнялась"},
                    {"name":"DNS","ok":False,"detail":error},
                    {"name":"Домен → IP","ok":False,"detail":"DNS-запрос не разрешился"},
                    {"name":"IP-адрес","ok":None,"detail":"Нет адреса для проверки"},
                    {"name":"TCP","ok":None,"detail":"Проверка не выполнялась"},
                    {"name":"TLS","ok":None,"detail":"Проверка не выполнялась"},
                    {"name":"DNS-сервер","ok":False,"detail":error}]
        else:
            try:
                api_key = ""
                if target.get("check_type") == "api":
                    try:
                        api_key = reveal_secret(target.get("api_key", ""))
                    except Exception as exc:
                        logger.warning("API key for target %s cannot be decrypted (%s)", target_id, type(exc).__name__)
                        raise RuntimeError("API key cannot be decrypted for this Windows account; re-add this API service with its key") from exc
                left = check_time_left()
                if target.get("check_type") == "api":
                    diagnostics, code, elapsed, error = await asyncio.wait_for(
                        run_blocking(diagnose_api, target["url"], left, api_key, target.get("api_provider", "custom")),
                        timeout=left,
                    )
                else:
                    diagnostics, code, elapsed, error = await asyncio.wait_for(
                        run_blocking(diagnose_url, target["url"], left, api_key),
                        timeout=left,
                    )
            except asyncio.TimeoutError:
                diagnostics, code, elapsed, error = [], None, None, "TimeoutError: истекло общее время проверки сервиса"
            except Exception as exc:
                diagnostics, code, elapsed, error = [], None, None, f"{type(exc).__name__}: {str(exc)[:150]}"
            if target.get("check_type") == "api" and code in (401, 403):
                error = f"API authorization failed: HTTP {code}"
            if code is not None and target["url"].lower().startswith("https://"):
                try:
                    left = check_time_left()
                    days = await asyncio.wait_for(
                        run_blocking(certificate_days, target["url"], left), timeout=left
                    )
                except Exception as exc:
                    logger.warning("SSL certificate check failed for target %s: %s", target_id, type(exc).__name__)

        # A monitored URL/API endpoint is available only for successful 2xx/3xx
        # responses. Client/server errors (including 401/403/404/429) are DOWN.
        status = "DOWN" if error or (code is not None and not 200 <= code < 400) else ("SLOW" if elapsed is not None and elapsed > cfg["slow_threshold_ms"] else "UP")
        stamp = datetime.now(timezone.utc)
        should_alert = False
        was_down = False
        was_alerted = False
        with connect() as c:
            current = c.execute("SELECT outage_since,alert_sent FROM targets WHERE id=?", (target_id,)).fetchone()
            if status == "DOWN":
                since = current["outage_since"] if current and current["outage_since"] else stamp.isoformat()
                c.execute("UPDATE targets SET outage_since=? WHERE id=?", (since, target_id))
                duration = (stamp - datetime.fromisoformat(since)).total_seconds()
                alert_minutes = target.get("alert_after_minutes") or cfg["alert_after_minutes"]
                should_alert = bool(current and not current["alert_sent"] and duration >= alert_minutes * 60)
                if should_alert:
                    c.execute("UPDATE targets SET alert_sent=1 WHERE id=?", (target_id,))
                    message = f"🔴 ServiceWatch: длительный сбой\n{target['name']}\n{safe_url_for_notification(target['url'])}\nНедоступен более {alert_minutes} мин.\nДетали доступны в журнале приложения."
                    now_iso = stamp.isoformat()
                    c.execute("""INSERT OR IGNORE INTO notification_outbox(target_id,event_key,message,state,next_attempt_at,created_at)
                        VALUES(?,?,?,'PENDING',?,?)""", (target_id, "outage:" + since, message, now_iso, now_iso))
            else:
                was_down = bool(current and current["outage_since"])
                was_alerted = bool(current and current["alert_sent"])
                c.execute("UPDATE targets SET outage_since=NULL,alert_sent=0 WHERE id=?", (target_id,))
            checked_at = stamp.isoformat()
            c.execute("INSERT INTO checks(target_id,checked_at,status,status_code,response_ms,error,ssl_days) VALUES(?,?,?,?,?,?,?)",
                      (target_id, checked_at, status, code, elapsed, error, days))
            c.execute("""UPDATE targets SET last_status=?,last_response_ms=?,last_ssl_days=?,last_checked_at=?,diagnostics_json=?
                         WHERE id=?""",
                      (status, elapsed, days, checked_at, json.dumps(diagnostics, ensure_ascii=False), target_id))
        if status != "DOWN" and was_down and was_alerted and get_settings()["notify_recovery"]:
            message = f"🟢 ServiceWatch: сервис восстановлен\n{target['name']}\n{safe_url_for_notification(target['url'])}"
            with connect() as db:
                now_iso = stamp.isoformat()
                db.execute("""INSERT OR IGNORE INTO notification_outbox(target_id,event_key,message,state,next_attempt_at,created_at)
                    VALUES(?,?,?,'PENDING',?,?)""", (target_id, "recovery:" + checked_at, message, now_iso, now_iso))
        return status

async def _target_monitor_worker(target_id):
    """Independent schedule per target: one slow check never delays other targets."""
    while True:
        with connect() as db:
            row = db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
        if row is None:
            return
        target = dict(row)
        cfg = effective_settings(target)
        if target["enabled"]:
            async with CHECK_LIMITER:
                try:
                    await check(target)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Monitor check crashed for target %s", target_id)
        # Read the latest interval after each check; this worker sleeps alone.
        await asyncio.sleep(max(1, int(cfg["interval"])))


async def monitor():
    workers = {}
    last_maintenance = 0.0
    try:
        while True:
            if time.monotonic() - last_maintenance >= 3600:
                with connect() as db:
                    history_cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
                    outbox_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
                    db.execute("DELETE FROM checks WHERE checked_at < ?", (history_cutoff,))
                    db.execute("DELETE FROM notification_outbox WHERE state IN ('SENT','CANCELLED') AND COALESCE(sent_at,created_at) < ?", (outbox_cutoff,))
                last_maintenance = time.monotonic()
            cfg = get_settings()
            await CHECK_LIMITER.set_limit(cfg["concurrency"])
            with connect() as db:
                rows = db.execute("SELECT id FROM targets").fetchall()
            active_ids = {int(row["id"]) for row in rows}
            for target_id in active_ids:
                task = workers.get(target_id)
                if task is None or task.done():
                    if task is not None:
                        try:
                            task.result()
                        except asyncio.CancelledError:
                            pass
                        except Exception:
                            logger.exception("Target scheduler crashed for %s; restarting", target_id)
                    workers[target_id] = asyncio.create_task(
                        _target_monitor_worker(target_id), name=f"servicewatch-target-{target_id}"
                    )
            for target_id in set(workers) - active_ids:
                workers.pop(target_id).cancel()
            await asyncio.sleep(1)
    finally:
        for task in workers.values():
            task.cancel()
        if workers:
            await asyncio.gather(*workers.values(), return_exceptions=True)


async def supervise_background(name, factory):
    """Restart long-lived background workers after unexpected failures."""
    while True:
        try:
            await factory()
            logger.warning("Background task %s exited unexpectedly; restarting", name)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Background task %s failed; restarting", name)
        await asyncio.sleep(3)

@asynccontextmanager
async def lifespan(app):
    init_db()
    task = asyncio.create_task(supervise_background("monitor", monitor))
    tg_task = asyncio.create_task(supervise_background("telegram_poll", telegram_poll))
    outbox_task = asyncio.create_task(supervise_background("notification_outbox", deliver_outbox))
    yield
    task.cancel(); tg_task.cancel(); outbox_task.cancel()
    await asyncio.gather(task, tg_task, outbox_task, return_exceptions=True)
    CHECK_EXECUTOR.shutdown(wait=False, cancel_futures=True)

app = FastAPI(title="ServiceWatch", version="2.8.2", lifespan=lifespan)

@app.middleware("http")
async def local_origin_only(request, call_next):
    # The desktop backend is loopback-only. Reject foreign Host/Origin values to
    # reduce browser-based DNS-rebinding/CSRF access to its unauthenticated API.
    host_header = request.headers.get("host", "")
    host_name = urlparse("//" + host_header).hostname
    if host_name not in ("127.0.0.1", "localhost"):
        from fastapi.responses import PlainTextResponse
        return PlainTextResponse("Local ServiceWatch endpoint only", status_code=403)
    origin = request.headers.get("origin")
    if origin:
        origin_host = urlparse(origin).hostname
        if origin_host not in ("127.0.0.1", "localhost"):
            from fastapi.responses import PlainTextResponse
            return PlainTextResponse("Cross-origin requests are not allowed", status_code=403)
    return await call_next(request)
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

@app.get("/", response_class=HTMLResponse)
async def home():
    return open(os.path.join(BASE_DIR, "static", "index.html"), encoding="utf-8").read()

@app.get("/api/summary")
async def summary():
    cfg = get_settings()
    with connect() as c:
        targets = [dict(r) for r in c.execute("""SELECT id,name,url,enabled,interval,timeout,slow_threshold_ms,check_type,dns_https,dns_query,alert_after_minutes,
          last_status AS status,last_response_ms AS response_ms,last_checked_at AS checked_at,
          last_ssl_days AS ssl_days FROM targets ORDER BY id DESC""").fetchall()]
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        avg = c.execute("SELECT AVG(response_ms) FROM checks WHERE checked_at >= ?", (cutoff,)).fetchone()[0]
        diagnostics = {str(r["id"]): json.loads(r["diagnostics_json"] or "[]") for r in c.execute("SELECT id,diagnostics_json FROM targets")}
    return {"targets":targets,"diagnostics":diagnostics,"total":len(targets),"up":sum(t["status"]=="UP" for t in targets),
            "down":sum(t["status"]=="DOWN" for t in targets),"slow":sum(t["status"]=="SLOW" for t in targets),
            "avg_response_ms":round(avg,1) if avg else 0, **{k:v for k,v in cfg.items() if k not in ("telegram_bot_token", "telegram_chat_id", "telegram_chat_ids", "telegram_usernames", "telegram_username", "telegram_user_chats")},
            "telegram_token_configured":bool(cfg["telegram_bot_token"])}

@app.get("/api/ui-preferences")
async def read_ui_preferences():
    defaults = {"language": "ru", "dashboard_layout": [], "service_order": [], "service_sort": "manual", "dashboard_background": "#191919"}
    with connect() as c:
        row = c.execute("SELECT value FROM settings WHERE key='ui_preferences'").fetchone()
    if not row:
        return defaults
    try:
        saved = json.loads(row["value"])
    except (TypeError, ValueError):
        return defaults
    if not isinstance(saved, dict):
        return defaults
    result = {**defaults, **saved}
    if result["language"] not in ("en", "ru", "uk"):
        result["language"] = "ru"
    if result["service_sort"] not in ("manual", "name", "status", "response"):
        result["service_sort"] = "manual"
    if not isinstance(result["dashboard_layout"], list):
        result["dashboard_layout"] = []
    else:
        clean_layout = []
        for entry in result["dashboard_layout"][:12]:
            if not isinstance(entry, dict) or entry.get("id") not in {"heading", "metrics", "services", "history"}:
                continue
            try:
                span = max(2, min(12, int(entry.get("span")))) if entry.get("span") is not None else None
            except (TypeError, ValueError):
                span = None
            try:
                height_value = int(entry.get("height")) if entry.get("height") is not None else None
            except (TypeError, ValueError):
                height_value = None
            if height_value is not None:
                height_value = max(120, min(1800, height_value))
            clean_layout.append({"id": entry["id"], "order": len(clean_layout), "span": span, "height": height_value})
        result["dashboard_layout"] = clean_layout
    if not isinstance(result.get("dashboard_background"), str) or not __import__("re").fullmatch(r"#[0-9a-fA-F]{6}", result["dashboard_background"]):
        result["dashboard_background"] = "#191919"
    if not isinstance(result["service_order"], list):
        result["service_order"] = []
    else:
        clean_order = []
        for target_id in result["service_order"][:5000]:
            try:
                value = int(target_id)
            except (TypeError, ValueError):
                continue
            if value > 0 and value not in clean_order:
                clean_order.append(value)
        result["service_order"] = clean_order
    return result


@app.put("/api/ui-preferences")
async def update_ui_preferences(item: UIPreferencesIn):
    if item.language not in ("en", "ru", "uk"):
        raise HTTPException(400, "Unsupported interface language")
    if item.service_sort not in ("manual", "name", "status", "response"):
        raise HTTPException(400, "Unsupported service sort mode")
    known_widgets = {"heading", "metrics", "services", "history"}
    clean_layout = []
    seen_widgets = set()
    for position, entry in enumerate(item.dashboard_layout[:12]):
        if not isinstance(entry, dict):
            continue
        widget_id = entry.get("id")
        if widget_id not in known_widgets or widget_id in seen_widgets:
            continue
        seen_widgets.add(widget_id)
        try:
            span = max(2, min(12, int(entry.get("span")))) if entry.get("span") is not None else None
        except (TypeError, ValueError):
            span = None
        try:
            height_value = int(entry.get("height")) if entry.get("height") is not None else None
        except (TypeError, ValueError):
            height_value = None
        if height_value is not None:
            height_value = max(120, min(1800, height_value))
        clean_layout.append({"id": widget_id, "order": position, "span": span, "height": height_value})
    clean_order = []
    for target_id in item.service_order[:5000]:
        try:
            value = int(target_id)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in clean_order:
            clean_order.append(value)
    import re
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", item.dashboard_background or ""):
        raise HTTPException(400, "Invalid dashboard background color")
    saved = {
        "language": item.language,
        "dashboard_layout": clean_layout,
        "service_order": clean_order,
        "service_sort": item.service_sort,
        "dashboard_background": item.dashboard_background,
    }
    with connect() as c:
        c.execute(
            "INSERT INTO settings(key,value) VALUES('ui_preferences',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(saved, ensure_ascii=False),),
        )
    return {"ok": True, **saved}


@app.get("/api/settings")
async def read_settings():
    s=get_settings()
    s["telegram_token_configured"]=bool(s.pop("telegram_bot_token"))
    s["telegram_chat_linked"]=bool(s.get("telegram_chat_id", "")) or bool(s.get("telegram_user_chats", "{}") not in ("", "{}"))
    s.pop("telegram_chat_id", None)
    s.pop("telegram_user_chats", None)
    s["telegram_chat_ids"]=s.get("telegram_chat_ids","")
    return s

@app.put("/api/settings")
async def update_settings(item: SettingsIn):
    if not 5 <= item.interval <= 3600: raise HTTPException(400,"Интервал: 5–3600 секунд")
    if not 1 <= item.timeout <= 60: raise HTTPException(400,"Тайм-аут: 1–60 секунд")
    if not 100 <= item.slow_threshold_ms <= 60000: raise HTTPException(400,"Порог: 100–60000 мс")
    if not 1 <= item.concurrency <= 300: raise HTTPException(400,"Параллельность: 1–300")
    if not 1 <= item.alert_after_minutes <= 1440: raise HTTPException(400,"Порог уведомления: 1–1440 минут")
    with connect() as c:
        values=item.model_dump()
        token=values.pop("telegram_bot_token").strip()
        old_token_row = c.execute("SELECT value FROM settings WHERE key='telegram_bot_token'").fetchone()
        old_token = ""
        if old_token_row:
            try:
                old_token = reveal_secret(old_token_row["value"])
            except Exception:
                # A replacement token can repair a token encrypted under another Windows account.
                old_token = ""
        token_changed = bool(token) and token != old_token
        old_user=c.execute("SELECT value FROM settings WHERE key='telegram_usernames'").fetchone()
        new_user=", ".join(dict.fromkeys(x.strip().lstrip("@").lower() for x in values.get("telegram_usernames","").replace(";", ",").split(",") if x.strip()))
        old_names=", ".join(dict.fromkeys(x.strip().lstrip("@").lower() for x in (old_user["value"] if old_user else "").replace(";", ",").split(",") if x.strip()))
        if old_user and old_names != new_user:
            row = c.execute("SELECT value FROM settings WHERE key='telegram_user_chats'").fetchone()
            try: linked = json.loads(row["value"]) if row else {}
            except (TypeError, ValueError): linked = {}
            allowed = set(new_user.split(", ")) if new_user else set()
            linked = {k: v for k, v in linked.items() if k in allowed}
            c.execute("INSERT INTO settings(key,value) VALUES('telegram_user_chats',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (json.dumps(linked),))
        values["telegram_usernames"] = new_user
        values["telegram_username"] = ""
        if not values.get("telegram_chat_ids"):
            legacy_ids = c.execute("SELECT value FROM settings WHERE key='telegram_chat_ids'").fetchone()
            values["telegram_chat_ids"] = legacy_ids["value"] if legacy_ids else ""
        for k,v in values.items():
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,str(int(v) if isinstance(v,bool) else v)))
        if token:
            c.execute("INSERT INTO settings(key,value) VALUES('telegram_bot_token',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(protect_secret(token),))
        if token_changed:
            c.execute("INSERT INTO settings(key,value) VALUES('telegram_update_offset','0') ON CONFLICT(key) DO UPDATE SET value='0'")
            c.execute("INSERT INTO settings(key,value) VALUES('telegram_user_chats','{}') ON CONFLICT(key) DO UPDATE SET value='{}'")
        if not values.get("telegram_enabled"):
            c.execute("UPDATE notification_outbox SET state='CANCELLED' WHERE state IN ('PENDING','FAILED')")
    return await read_settings()

@app.post("/api/targets")
async def add_target(item: TargetIn):
    name=item.name.strip()
    if not name: raise HTTPException(400,"Название обязательно")
    url=item.url.strip()
    if item.check_type not in ("url","dns","api"): raise HTTPException(400,"Неизвестный тип проверки")
    if item.check_type == "api" and item.api_provider not in API_PROVIDERS:
        raise HTTPException(400, "Неизвестный AI/API-провайдер")
    if item.check_type == "api" and item.api_provider != "ollama" and not item.api_key.strip():
        raise HTTPException(400, "Для выбранного провайдера требуется API Key")
    if item.check_type != "dns":
        try:
            validate_http_url(url)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    if item.check_type == "dns" and item.dns_https:
        try:
            validate_http_url(url, https_only=True)
        except ValueError as exc:
            raise HTTPException(400, "Для DoH укажите корректный HTTPS URL резолвера: " + str(exc)) from exc
    if item.check_type == "dns" and not item.dns_https:
        import ipaddress
        try: ipaddress.ip_address(url)
        except ValueError: raise HTTPException(400, "Для UDP DNS укажите IP-адрес DNS-сервера")
    if item.check_type == "dns":
        q = item.dns_query.strip().rstrip(".")
        try:
            labels = [part.encode("idna") for part in q.split(".")]
            if not q or len(q) > 253 or any(not part or len(part) > 63 for part in labels):
                raise ValueError()
        except (UnicodeError, ValueError):
            raise HTTPException(400, "Укажите корректное доменное имя для DNS-проверки")
    if len(item.api_key) > 4096: raise HTTPException(400, "API Key слишком длинный")
    if not url: raise HTTPException(400,"Укажите адрес или IP DNS-сервера")
    if item.interval is not None and not 5 <= item.interval <= 3600: raise HTTPException(400,"Интервал: 5–3600 секунд")
    if item.alert_after_minutes is not None and not 1 <= item.alert_after_minutes <= 1440:
        raise HTTPException(400, "Индивидуальный порог уведомления: 1–1440 минут")
    try:
        with connect() as c:
            cur=c.execute("INSERT INTO targets(name,url,created_at,check_type,dns_https,api_key,api_provider,interval,alert_after_minutes,dns_query) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (name,url,datetime.now(timezone.utc).isoformat(),item.check_type,int(item.dns_https),protect_secret(item.api_key),item.api_provider,item.interval,item.alert_after_minutes,item.dns_query.strip().rstrip(".")))
            return {"id":cur.lastrowid,"name":name,"url":url,"check_type":item.check_type}
    except sqlite3.IntegrityError: raise HTTPException(409,"Этот URL уже добавлен")

@app.get("/api/targets/{target_id}")
async def read_target(target_id: int):
    with connect() as c:
        row = c.execute("SELECT id,name,url,enabled,interval,timeout,slow_threshold_ms,check_type,dns_https,dns_query,alert_after_minutes,last_status,last_response_ms,last_ssl_days,last_checked_at FROM targets WHERE id=?", (target_id,)).fetchone()
    if not row: raise HTTPException(404, "Сервис не найден")
    return dict(row)

@app.patch("/api/targets/{target_id}")
async def patch_target(target_id:int, item:TargetSettingsIn):
    values=item.model_dump(exclude_unset=True)
    for k,v in values.items():
        if v is not None and ((k=="interval" and not 5<=v<=3600) or (k=="timeout" and not 1<=v<=60) or (k=="slow_threshold_ms" and not 100<=v<=60000) or (k=="alert_after_minutes" and not 1<=v<=1440)):
            raise HTTPException(400,"Проверьте индивидуальные настройки сервиса (порог уведомления: 1–1440 минут)")
    with connect() as c:
        row=c.execute("SELECT id FROM targets WHERE id=?",(target_id,)).fetchone()
        if not row: raise HTTPException(404,"Сервис не найден")
        for k,v in values.items(): c.execute(f"UPDATE targets SET {k}=? WHERE id=?",(v,target_id))
    return {"ok":True}

@app.post("/api/targets/{target_id}/toggle")
async def toggle_target(target_id:int):
    with connect() as c:
        row=c.execute("SELECT enabled FROM targets WHERE id=?",(target_id,)).fetchone()
        if not row: raise HTTPException(404,"Сервис не найден")
        enabled=0 if row["enabled"] else 1
        c.execute("UPDATE targets SET enabled=? WHERE id=?",(enabled,target_id))
    return {"enabled":enabled}

@app.delete("/api/targets/{target_id}")
async def delete_target(target_id:int):
    async with target_lock(target_id):
        with connect() as c:
            c.execute("UPDATE notification_outbox SET state='CANCELLED' WHERE target_id=? AND state IN ('PENDING','FAILED')", (target_id,))
            c.execute("DELETE FROM checks WHERE target_id=?",(target_id,))
            cur=c.execute("DELETE FROM targets WHERE id=?",(target_id,))
            if not cur.rowcount: raise HTTPException(404,"Сервис не найден")
    return {"ok":True}

@app.get("/api/targets/{target_id}/history")
async def history(target_id:int,limit:int=100):
    with connect() as c:
        rows=c.execute("SELECT id,checked_at,status,status_code,response_ms,error,ssl_days FROM checks WHERE target_id=? ORDER BY id DESC LIMIT ?",(target_id,min(max(limit,1),500))).fetchall()
    return [dict(r) for r in reversed(rows)]

@app.post("/api/targets/{target_id}/check")
async def check_now(target_id:int):
    with connect() as c:
        t=c.execute("SELECT * FROM targets WHERE id=?",(target_id,)).fetchone()
    if not t: raise HTTPException(404,"Сервис не найден")
    if not t["enabled"]: raise HTTPException(409,"Мониторинг этого сервиса приостановлен")
    return {"status":await check(dict(t))}
