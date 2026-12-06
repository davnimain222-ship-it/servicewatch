import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

# A bounded resolver pool prevents timed-out getaddrinfo calls from creating
# one permanently lingering daemon thread per check.
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=300, thread_name_prefix="servicewatch-dns")


def validate_http_url(url, *, https_only=False):
    """Validate scheme, host and explicit port before storing/using a URL."""
    value = str(url or "").strip()
    if not value or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("Укажите корректный URL без пробелов и управляющих символов")
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port  # Raises ValueError for malformed/out-of-range ports.
    except ValueError as exc:
        raise ValueError("Некорректный URL или номер порта") from exc
    allowed = ("https",) if https_only else ("http", "https")
    if scheme not in allowed or not parsed.netloc or not host or parsed.netloc.endswith(":"):
        expected = "HTTPS" if https_only else "HTTP/HTTPS"
        raise ValueError(f"Укажите полноценный URL с адресом сервера и схемой {expected}")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Порт должен быть в диапазоне 1–65535")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Некорректное имя сервера в URL") from exc
        if len(ascii_host) > 253:
            raise ValueError("Имя сервера в URL слишком длинное")
        labels = ascii_host.rstrip(".").split(".")
        if any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
               for label in labels):
            raise ValueError("Некорректное имя сервера в URL")
    return parsed


def _getaddrinfo_before_deadline(host, port, deadline):
    """Resolve in a bounded pool; timed-out work cannot create unbounded threads."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Истекло общее время HTTP-проверки")
    future = _DNS_EXECUTOR.submit(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
    try:
        return future.result(timeout=remaining)
    except TimeoutError as exc:
        future.cancel()  # Cancels queued work; running OS resolver calls remain bounded by the pool.
        raise TimeoutError("Истекло время системного DNS-разрешения") from exc


def diagnose_url(url, timeout, api_key=""):
    """Diagnose connectivity with one overall deadline and a bounded HTTP request."""
    started = time.monotonic()
    total_timeout = max(0.1, float(timeout))
    deadline = started + total_timeout
    try:
        parsed = validate_http_url(url)
    except ValueError as exc:
        return [], None, None, str(exc)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    stages = []

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError("Истекло общее время проверки сервиса")
        return value

    def add(name, ok, detail):
        stages.append({"name": name, "ok": bool(ok), "detail": str(detail)[:180]})

    # Connectivity probes are diagnostic only and must not consume the full
    # budget needed for checking the configured target.
    probe_deadline = min(deadline, started + min(1.0, total_timeout * 0.2))
    internet_ok = False
    internet_errors = []
    for probe_ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        probe_remaining = probe_deadline - time.monotonic()
        if probe_remaining <= 0:
            break
        try:
            with socket.create_connection((probe_ip, 443), timeout=min(0.4, probe_remaining)):
                internet_ok = True
                break
        except OSError as exc:
            internet_errors.append(type(exc).__name__)
    add("Интернет", internet_ok,
        "Есть выход к внешнему узлу" if internet_ok else
        "Не удалось подключиться к контрольным внешним узлам: " + ", ".join(internet_errors))

    try:
        infos = _getaddrinfo_before_deadline(host, port, deadline)
        addresses = list(dict.fromkeys(item[4][0] for item in infos))
        if not addresses:
            raise OSError("DNS не вернул адреса")
        add("DNS", True, "Системный DNS вернул ответ")
        add("Домен → IP", True, ", ".join(addresses))
    except (OSError, TimeoutError) as exc:
        add("DNS", False, str(exc))
        add("Домен → IP", False, "IP-адрес не получен")
        add("IP-адрес", False, "Проверка невозможна без IP")
        add("TCP", False, "Проверка невозможна без IP")
        add("TLS", False, "Проверка невозможна без TCP")
        add("HTTP-сервер", False, "Запрос не выполнен")
        return stages, None, None, f"DNS: {exc}"

    connected, last_error = None, None
    for address in addresses:
        left = deadline - time.monotonic()
        if left <= 0:
            last_error = TimeoutError("Истекло общее время проверки сервиса")
            break
        sock = None
        try:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(left)
            sock.connect((address, port))
            connected = (sock, address)
            break
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    if connected:
        sock, chosen_ip = connected
        add("IP-адрес", True, f"{chosen_ip} отвечает на TCP-порту {port}")
        add("TCP", True, f"Отдельная TCP-проверка {chosen_ip}:{port} успешна")
        try:
            left = remaining()
            sock.settimeout(left)
            if parsed.scheme == "https":
                tls_sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
                add("TLS", True, f"Отдельный TLS handshake: {tls_sock.version()}, сертификат проверен")
                tls_sock.close()
            else:
                add("TLS", True, "Не требуется для HTTP")
                sock.close()
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            add("TLS", False, f"{type(exc).__name__}: {exc}")
            try:
                sock.close()
            except OSError:
                pass
    else:
        add("IP-адрес", False, f"Нет соединения: {type(last_error).__name__ if last_error else 'ошибка'}")
        add("TCP", False, str(last_error or "Соединение не установлено"))
        add("TLS", False, "TLS невозможен без TCP")

    headers = {"User-Agent": "ServiceWatch/2.8.2"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        left = remaining()
        request_started = time.monotonic()
        # Streaming checks response headers and closes the body immediately; a
        # large or endless response body must not extend a monitoring cycle.
        request_timeout = httpx.Timeout(connect=left, read=left, write=left, pool=left)
        with httpx.Client(follow_redirects=True, trust_env=True, timeout=request_timeout, max_redirects=5) as client:
            with client.stream("GET", url, headers=headers) as response:
                status_code = response.status_code
        elapsed_ms = (time.monotonic() - request_started) * 1000
        ok = 200 <= status_code < 400
        add("HTTP-сервер", ok, f"Отдельный HTTP-запрос: HTTP {status_code}")
        error = None if ok else f"HTTP {status_code}"
        return stages, status_code, elapsed_ms, error
    except Exception as exc:
        add("HTTP-сервер", False, f"{type(exc).__name__}: {str(exc)[:120]}")
        return stages, None, None, f"{type(exc).__name__}: {str(exc)[:150]}"



# Provider-specific, non-generative authentication probes. These endpoints list
# models or identify the credential; they do not create billable completions.
API_PROVIDERS = {
    "openai": {"name": "OpenAI", "url": "https://api.openai.com/v1/models", "auth": "bearer"},
    "grok": {"name": "Grok (xAI)", "url": "https://api.x.ai/v1/models", "auth": "bearer"},
    "anthropic": {"name": "Claude (Anthropic)", "url": "https://api.anthropic.com/v1/models", "auth": "anthropic"},
    "gemini": {"name": "Google Gemini", "url": "https://generativelanguage.googleapis.com/v1beta/models", "auth": "google"},
    "deepseek": {"name": "DeepSeek", "url": "https://api.deepseek.com/models", "auth": "bearer"},
    "groq": {"name": "Groq", "url": "https://api.groq.com/openai/v1/models", "auth": "bearer"},
    "mistral": {"name": "Mistral", "url": "https://api.mistral.ai/v1/models", "auth": "bearer"},
    "cohere": {"name": "Cohere", "url": "https://api.cohere.com/v1/models", "auth": "bearer"},
    "together": {"name": "Together AI", "url": "https://api.together.xyz/v1/models", "auth": "bearer"},
    "cerebras": {"name": "Cerebras", "url": "https://api.cerebras.ai/v1/models", "auth": "bearer"},
    "nvidia": {"name": "NVIDIA NIM", "url": "https://integrate.api.nvidia.com/v1/models", "auth": "bearer"},
    "moonshot": {"name": "Moonshot AI (Kimi)", "url": "https://api.moonshot.ai/v1/models", "auth": "bearer"},
    "qwen": {"name": "Qwen (Alibaba DashScope)", "url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models", "auth": "bearer"},
    "openrouter": {"name": "OpenRouter", "url": "https://openrouter.ai/api/v1/key", "auth": "bearer"},
    "huggingface": {"name": "Hugging Face", "url": "https://huggingface.co/api/whoami-v2", "auth": "hf"},
    "ollama": {"name": "Ollama (локально)", "url": "http://localhost:11434/api/tags", "auth": "none"},
    "custom": {"name": "Свой OpenAI-compatible API", "url": "", "auth": "bearer"},
}

def diagnose_api(url, timeout, api_key="", provider="custom"):
    """Check API credentials using a provider's non-generative endpoint."""
    started = time.monotonic()
    try:
        validate_http_url(url)
    except ValueError as exc:
        return [], None, None, str(exc)
    config = API_PROVIDERS.get(provider, API_PROVIDERS["custom"])
    headers = {"User-Agent": "ServiceWatch/2.8", "Accept": "application/json"}
    if config["auth"] == "bearer":
        headers["Authorization"] = f"Bearer {api_key}"
    elif config["auth"] == "anthropic":
        headers.update({"x-api-key": api_key, "anthropic-version": "2023-06-01"})
    elif config["auth"] == "google":
        headers["x-goog-api-key"] = api_key
    elif config["auth"] == "hf":
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        with httpx.Client(follow_redirects=False, trust_env=True, timeout=httpx.Timeout(max(.1, float(timeout))),
                          max_redirects=0) as client:
            response = client.get(url, headers=headers)
        elapsed = (time.monotonic() - started) * 1000
        code = response.status_code
        if 200 <= code < 300:
            try:
                payload = response.json()
                models = payload.get("data") or payload.get("models") or [] if isinstance(payload, dict) else []
                detail = f"Авторизация успешна · HTTP {code}"
                if isinstance(models, list):
                    detail += f" · доступно элементов: {len(models)}"
            except Exception:
                detail = f"Ответ получен · HTTP {code}"
            error = None
            ok = True
        elif code in (401, 403):
            detail, error, ok = f"Ключ отклонён · HTTP {code}", f"Ошибка авторизации API: HTTP {code}", False
        elif code == 429:
            detail, error, ok = "Лимит запросов или квота провайдера · HTTP 429", "HTTP 429: rate limit/quota", False
        else:
            detail, error, ok = f"API вернул HTTP {code}", f"HTTP {code}", False
        stages = [
            {"name": "API-провайдер", "ok": True, "detail": config["name"]},
            {"name": "Авторизация", "ok": ok, "detail": detail},
            {"name": "HTTP API", "ok": ok, "detail": f"GET {urlsplit(url).hostname} · HTTP {code}"},
        ]
        return stages, code, elapsed, error
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:140]}"
        return [{"name": "API-провайдер", "ok": True, "detail": config["name"]},
                {"name": "Авторизация", "ok": False, "detail": error}], None, None, error


def certificate_days(url, timeout=4):
    parsed = validate_http_url(url, https_only=True)
    ctx = ssl.create_default_context()
    with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=parsed.hostname) as sock:
            cert = sock.getpeercert()
    expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (expiry - datetime.now(timezone.utc)).days
