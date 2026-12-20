"""Cross-platform core for VPN MIR (Windows & Linux).

Handles API calls, local cache, account/session storage, AES-GCM profile
decryption, server selection, autorenew settings, and endpoint extraction.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import pathlib
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API_BASE = "https://vpnmirapis.com"
API_HOST = "vpnmirapis.com"
LOCATIONS_URL = f"{API_BASE}/api/v1/locations.json?tier=patron"
PROFILE_KEY = b"QAM1Ta94n2WSgZAN9KoW67objsv19lzs"
DEFAULT_RENEW_SECONDS = 59 * 60
DEFAULT_MODE = "tun"  # "tun" (full system VPN via wintun) or "socks" (local SOCKS5 only)
IS_WINDOWS = os.name == "nt"


class CLIError(RuntimeError):
    """User-facing error with a readable Russian message."""


def _default_dirs() -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    home = pathlib.Path.home()
    if IS_WINDOWS:
        appdata = pathlib.Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        local = pathlib.Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        config_dir = appdata / "vpnmir"
        cache_dir = local / "vpnmir" / "cache"
        state_dir = local / "vpnmir" / "state"
        bin_dir = local / "vpnmir" / "bin"
    else:
        config_dir = pathlib.Path(os.environ.get("XDG_CONFIG_HOME", home / ".config")) / "vpnmir"
        cache_dir = pathlib.Path(os.environ.get("XDG_CACHE_HOME", home / ".cache")) / "vpnmir"
        state_dir = pathlib.Path(os.environ.get("XDG_STATE_HOME", home / ".local" / "state")) / "vpnmir"
        bin_dir = home / ".local" / "lib" / "vpnmir"
    return config_dir, cache_dir, state_dir, bin_dir


CONFIG_DIR, CACHE_DIR, STATE_DIR, BIN_DIR = _default_dirs()
ACCOUNT_FILE = CONFIG_DIR / "account.json"
SESSION_FILE = CONFIG_DIR / "session.json"
SETTINGS_FILE = CONFIG_DIR / "settings.json"
ACCOUNT_CACHE_FILE = CACHE_DIR / "account.json"
CACHE_FILE = CACHE_DIR / "locations.json"
STATE_FILE = STATE_DIR / "state.json"
TUN_STATE_FILE = STATE_DIR / "tun_state.json"
XRAY_CONFIG = STATE_DIR / "xray.json"
XRAY_PID = STATE_DIR / "xray.pid"
TUN2SOCKS_PID = STATE_DIR / "tun2socks.pid"
WATCHDOG_PID = STATE_DIR / "watchdog.pid"
LOG_FILE = STATE_DIR / "vpnmir.log"


def ensure_dirs() -> None:
    for directory in (CONFIG_DIR, CACHE_DIR, STATE_DIR, BIN_DIR):
        directory.mkdir(parents=True, exist_ok=True)
        if not IS_WINDOWS:
            try:
                directory.chmod(0o700)
            except OSError:
                pass


def secure_json(path: pathlib.Path, value: Any) -> None:
    ensure_dirs()
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with temp.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
    if not IS_WINDOWS:
        try:
            temp.chmod(0o600)
        except OSError:
            pass
    temp.replace(path)


def read_json(path: pathlib.Path, default: Any = None) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def request_json(url: str, *, method: str = "GET", body: Any = None, token: str | None = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("User-Agent", "vpnmir-cli/2.2-win")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise CLIError(f"API VPN MIR вернул HTTP {error.code}.") from error
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise CLIError(f"Ошибка API VPN MIR: {error}") from error


def has_account() -> bool:
    account = read_json(ACCOUNT_FILE, {}) or {}
    return bool(str(account.get("account_number", "")).strip())


def account_number() -> str:
    account = read_json(ACCOUNT_FILE, {}) or {}
    value = str(account.get("account_number", "")).strip()
    if not value:
        raise CLIError("Аккаунт не настроен. Выполните вход (vpnmir i или через окно).")
    return value


def save_account_and_login(raw_number: str) -> str:
    value = raw_number.strip()
    if not value:
        raise CLIError("Номер аккаунта не может быть пустым.")
    secure_json(ACCOUNT_FILE, {"account_number": value})
    for stale in (SESSION_FILE, ACCOUNT_CACHE_FILE):
        try:
            stale.unlink()
        except FileNotFoundError:
            pass
    return login(force=True)


def login(force: bool = False) -> str:
    session = read_json(SESSION_FILE, {}) or {}
    if not force and session.get("token"):
        return str(session["token"])
    result = request_json(
        f"{API_BASE}/api/v1/login",
        method="POST",
        body={"account_number": account_number()},
    )
    token = result.get("token")
    if not token:
        raise CLIError("API не вернул токен активации.")
    secure_json(SESSION_FILE, {"token": token})
    return str(token)


def fetch_account_info(refresh: bool = False) -> tuple[dict[str, Any], str]:
    if not refresh:
        cached = read_json(ACCOUNT_CACHE_FILE)
        if cached:
            return cached, "локальный кеш"
    info = request_json(f"{API_BASE}/api/v1/current_user.json", token=login())
    if isinstance(info, dict):
        secure_json(ACCOUNT_CACHE_FILE, info)
    return info, "API VPN MIR"


def mask_account(value: str) -> str:
    if len(value) <= 8:
        return "•" * len(value)
    return f"{value[:4]}{'•' * max(4, len(value) - 8)}{value[-4:]}"


def format_paid_until(raw: Any) -> str | None:
    if raw is None:
        return None
    dt: datetime | None = None
    if isinstance(raw, (int, float)):
        # Handle both Unix epoch and Apple CoreFoundation reference timestamps if ever returned
        try:
            dt = datetime.fromtimestamp(float(raw))
        except (ValueError, OSError, OverflowError):
            return None
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            dt = datetime.fromtimestamp(float(text))
        except ValueError:
            try:
                dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return text
    if dt is None:
        return None
    return dt.strftime("%d.%m.%Y %H:%M")


def format_account_lines(info: dict[str, Any], source: str) -> list[str]:
    lines = [
        f"Активация: {'активна' if info.get('has_active_access') else 'неактивна'}",
        f"Безлимитное время: {'да' if info.get('has_unlimited_time_access') else 'нет'}",
        f"Секретные серверы ⚡: {'доступны' if info.get('has_secret_servers_access') else 'недоступны'}",
        f"Дополнительные локации: {'доступны' if info.get('has_extra_locations_access') else 'недоступны'}",
    ]
    if paid := format_paid_until(info.get("paid_until")):
        lines.append(f"Оплачено до: {paid}")
    if raw_acc := str(info.get("account_number", "")).strip():
        lines.append(f"Аккаунт: {mask_account(raw_acc)}")
    lines.append(f"Источник: {source}")
    return lines


def fetch_locations() -> list[dict[str, Any]]:
    try:
        rows = request_json(LOCATIONS_URL)
        secure_json(CACHE_FILE, rows)
        return rows
    except CLIError:
        cached = read_json(CACHE_FILE)
        if cached:
            print("Предупреждение: сеть недоступна, используется локальный кеш.", file=sys.stderr)
            return cached
        raise


def load_locations(refresh: bool = False) -> list[dict[str, Any]]:
    if not refresh and CACHE_FILE.exists() and time.time() - CACHE_FILE.stat().st_mtime < 6 * 3600:
        cached = read_json(CACHE_FILE)
        if cached:
            return cached
    return fetch_locations()


def find_location(rows: list[dict[str, Any]], query: str) -> dict[str, Any]:
    query_folded = query.casefold()
    exact = [row for row in rows if str(row["id"]) == query or row["code"].casefold() == query_folded]
    matches = exact or [row for row in rows if query_folded in f"{row['name']} {row['city_name']}".casefold()]
    if not matches:
        raise CLIError(f"Локация «{query}» не найдена. Выполните: vpnmir l")
    if len(matches) != 1:
        raise CLIError("Найдено несколько локаций. Укажите ID.")
    return matches[0]


def choose_server(location: dict[str, Any], requested: int | None = None, include_offline: bool = False) -> dict[str, Any]:
    servers = [item for item in location["servers"] if all(item.get(key) for key in ("hash", "iv", "tag"))]
    if requested is not None:
        servers = [item for item in servers if item["id"] == requested]
    if not include_offline:
        online = [item for item in servers if item.get("is_online") is not False]
        if online:
            servers = online
        elif servers:
            print("Предупреждение: API помечает серверы как offline; пробую наименее загруженный.", file=sys.stderr)
    if not servers:
        raise CLIError("Подходящий сервер не найден. Добавьте --try-offline.")
    return sorted(servers, key=lambda item: (item.get("is_online") is False, item.get("load", 10**9)))[0]


def decrypt_config(server: dict[str, Any]) -> dict[str, Any]:
    try:
        ciphertext = base64.b64decode(server["hash"])
        nonce = base64.b64decode(server["iv"])
        tag = base64.b64decode(server["tag"])
        config = json.loads(AESGCM(PROFILE_KEY).decrypt(nonce, ciphertext + tag, None))
    except Exception as error:
        raise CLIError("Не удалось расшифровать профиль сервера.") from error
    if not config.get("outbounds"):
        raise CLIError("В профиле отсутствует конфигурация VPN.")
    return config


def ensure_socks_inbound(config: dict[str, Any], default_port: int = 10808) -> tuple[dict[str, Any], str, int]:
    """Guarantee a local SOCKS5 inbound exists in the Xray config."""
    cfg = json.loads(json.dumps(config))
    inbounds = cfg.setdefault("inbounds", [])
    for inbound in inbounds:
        if inbound.get("protocol") == "socks":
            host = str(inbound.get("listen") or "127.0.0.1")
            if host == "0.0.0.0":
                host = "127.0.0.1"
            port = int(inbound["port"])
            return cfg, host, port
    inbounds.append(
        {
            "tag": "vpnmir-socks",
            "listen": "127.0.0.1",
            "port": default_port,
            "protocol": "socks",
            "settings": {"udp": True, "auth": "noauth"},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        }
    )
    return cfg, "127.0.0.1", default_port


def proxy_endpoint(config: dict[str, Any]) -> tuple[str, int] | None:
    for inbound in config.get("inbounds", []):
        if inbound.get("protocol") == "socks":
            host = str(inbound.get("listen") or "127.0.0.1")
            return host, int(inbound["port"])
    return None


def _collect_hosts_from_value(value: Any, hosts: set[str]) -> None:
    if isinstance(value, dict):
        if isinstance(value.get("address"), str) and value["address"].strip():
            hosts.add(value["address"].strip())
        if isinstance(value.get("endpoint"), str) and value["endpoint"].strip():
            endpoint = value["endpoint"].strip()
            if endpoint.startswith("[") and "]" in endpoint:
                hosts.add(endpoint[1 : endpoint.index("]")])
            elif endpoint.count(":") == 1:
                hosts.add(endpoint.rsplit(":", 1)[0])
        for key in ("vnext", "servers", "peers", "settings"):
            if key in value:
                _collect_hosts_from_value(value[key], hosts)
    elif isinstance(value, list):
        for item in value:
            _collect_hosts_from_value(item, hosts)


def extract_bypass_ipv4s(config: dict[str, Any], server: dict[str, Any] | None = None, extra_hosts: tuple[str, ...] = (API_HOST,)) -> list[str]:
    """Return sorted unique public IPv4 addresses that must bypass the TUN interface."""
    hosts: set[str] = set(extra_hosts)
    if server and isinstance(server.get("ip"), str) and server["ip"].strip():
        hosts.add(server["ip"].strip())
    for outbound in config.get("outbounds", []):
        if outbound.get("protocol") in ("freedom", "blackhole", "dns", "loopback"):
            continue
        _collect_hosts_from_value(outbound.get("settings", {}), hosts)

    ips: set[str] = set()
    for host in hosts:
        try:
            addr = ipaddress.ip_address(host)
            if isinstance(addr, ipaddress.IPv4Address) and not addr.is_loopback and not addr.is_unspecified:
                ips.add(str(addr))
            continue
        except ValueError:
            pass
        try:
            for info in socket.getaddrinfo(host, None, family=socket.AF_INET):
                ip = info[4][0]
                addr = ipaddress.ip_address(ip)
                if isinstance(addr, ipaddress.IPv4Address) and not addr.is_loopback and not addr.is_unspecified:
                    ips.add(ip)
        except OSError:
            continue
    return sorted(ips)


def settings() -> dict[str, Any]:
    value = read_json(SETTINGS_FILE, {}) or {}
    mode = str(value.get("mode", DEFAULT_MODE)).lower()
    if mode not in ("tun", "socks"):
        mode = DEFAULT_MODE
    return {
        "enabled": bool(value.get("enabled", True)),
        "interval_seconds": max(60, int(value.get("interval_seconds", DEFAULT_RENEW_SECONDS))),
        "mode": mode,
    }


def save_settings(value: dict[str, Any]) -> None:
    mode = str(value.get("mode", DEFAULT_MODE)).lower()
    if mode not in ("tun", "socks"):
        mode = DEFAULT_MODE
    normalized = {
        "enabled": bool(value.get("enabled", True)),
        "interval_seconds": max(60, int(value.get("interval_seconds", DEFAULT_RENEW_SECONDS))),
        "mode": mode,
    }
    secure_json(SETTINGS_FILE, normalized)


def parse_connect_args(argv: list[str]) -> tuple[str | None, int | None, bool, str | None]:
    """Parse args after `connect`: (location_query, server_id, try_offline, mode_override)."""
    location_query: str | None = None
    server_id: int | None = None
    try_offline = False
    mode_override: str | None = None

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--server":
            if i + 1 >= len(argv):
                raise CLIError("После --server нужен числовой ID.")
            try:
                server_id = int(argv[i + 1])
            except ValueError as error:
                raise CLIError("После --server нужен числовой ID.") from error
            i += 2
            continue
        if arg == "--try-offline":
            try_offline = True
        elif arg == "--socks":
            mode_override = "socks"
        elif arg == "--tun":
            mode_override = "tun"
        elif arg.startswith("--"):
            raise CLIError(f"Неизвестный флаг: {arg}")
        elif location_query is None:
            location_query = arg
        i += 1

    return location_query, server_id, try_offline, mode_override
