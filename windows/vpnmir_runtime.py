"""Process, dependency, and Windows full-system TUN runtime for VPN MIR.

Uses:
  - Xray-core (xray.exe) to speak the exact decrypted VPN MIR protocol config
  - tun2socks + Wintun (tun2socks.exe + wintun.dll) to route ALL OS traffic
    through Xray's local SOCKS5 inbound on Windows.
"""

from __future__ import annotations

import ctypes
import io
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime
from typing import Any, Callable

import vpnmir_core as core

XRAY_WINDOWS_URL = "https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-windows-64.zip"
TUN2SOCKS_WINDOWS_URL = "https://github.com/xjasonlyu/tun2socks/releases/latest/download/tun2socks-windows-amd64.zip"
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"

TUN_ADAPTER_NAME = "vpnmir-tun"
TUN_ADDRESS = "198.18.0.1"
TUN_PREFIX = 30
TUN_GATEWAY = "198.18.0.2"
TUN_DNS = ("1.1.1.1", "8.8.8.8")

_CREATE_NO_WINDOW = 0x08000000 if core.IS_WINDOWS else 0
_DETACHED_PROCESS = 0x00000008 if core.IS_WINDOWS else 0
_CREATE_NEW_PROCESS_GROUP = 0x00000200 if core.IS_WINDOWS else 0
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259


def app_base_dir() -> pathlib.Path:
    if getattr(sys, "frozen", False):
        return pathlib.Path(sys.executable).resolve().parent
    return pathlib.Path(__file__).resolve().parent


def _search_dirs() -> list[pathlib.Path]:
    base = app_base_dir()
    return [base / "bin", base, core.BIN_DIR]


def find_binary(name: str, env_override: str | None = None) -> pathlib.Path | None:
    if env_override and os.environ.get(env_override):
        candidate = pathlib.Path(os.environ[env_override])
        if candidate.exists():
            return candidate
    for folder in _search_dirs():
        candidate = folder / name
        if candidate.exists():
            return candidate
    found = shutil.which(name)
    return pathlib.Path(found) if found else None


def is_admin() -> bool:
    if not core.IS_WINDOWS:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(args: list[str] | None = None) -> bool:
    if not core.IS_WINDOWS:
        return False
    params = subprocess.list2cmdline(args if args is not None else sys.argv[1:])
    if getattr(sys, "frozen", False):
        exe = sys.executable
    else:
        exe = sys.executable
        script = str(pathlib.Path(__file__).resolve().parent / "main.py")
        params = subprocess.list2cmdline([script] + (args if args is not None else sys.argv[1:]))
    result = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return int(result) > 32


def _download_bytes(url: str, label: str, progress: Callable[[str], None] | None = None) -> bytes:
    if progress:
        progress(f"Скачивание {label}...")
    req = urllib.request.Request(url, headers={"User-Agent": "vpnmir-cli/2.2-win"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        return resp.read()


def ensure_windows_deps(need_tun: bool = True, progress: Callable[[str], None] | None = None) -> dict[str, pathlib.Path]:
    """Ensure xray.exe (and tun2socks.exe + wintun.dll for TUN) exist locally."""
    core.ensure_dirs()
    target_dir = core.BIN_DIR
    result: dict[str, pathlib.Path] = {}

    xray = find_binary("xray.exe", "VPNMIR_XRAY")
    if not xray:
        if not core.IS_WINDOWS:
            raise core.CLIError("Xray не найден. Установите Xray-core или задайте VPNMIR_XRAY.")
        data = _download_bytes(XRAY_WINDOWS_URL, "Xray-core", progress)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in zf.namelist():
                if pathlib.PurePosixPath(member).name.lower() == "xray.exe":
                    out = target_dir / "xray.exe"
                    out.write_bytes(zf.read(member))
                    xray = out
                    break
        if not xray:
            raise core.CLIError("Не удалось извлечь xray.exe из архива релиза.")
    result["xray"] = xray

    if not need_tun:
        return result

    tun2socks = find_binary("tun2socks.exe", "VPNMIR_TUN2SOCKS")
    if not tun2socks:
        if not core.IS_WINDOWS:
            raise core.CLIError("tun2socks не найден.")
        data = _download_bytes(TUN2SOCKS_WINDOWS_URL, "tun2socks", progress)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in zf.namelist():
                name = pathlib.PurePosixPath(member).name.lower()
                if name.startswith("tun2socks") and name.endswith(".exe"):
                    out = target_dir / "tun2socks.exe"
                    out.write_bytes(zf.read(member))
                    tun2socks = out
                    break
        if not tun2socks:
            raise core.CLIError("Не удалось извлечь tun2socks.exe из архива релиза.")
    result["tun2socks"] = tun2socks

    wintun = find_binary("wintun.dll")
    if not wintun:
        if not core.IS_WINDOWS:
            raise core.CLIError("wintun.dll не найден.")
        data = _download_bytes(WINTUN_URL, "Wintun", progress)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in zf.namelist():
                norm = member.replace("\\", "/").lower()
                if norm.endswith("amd64/wintun.dll"):
                    # Keep wintun.dll next to tun2socks.exe so Windows loader finds it immediately
                    out = tun2socks.parent / "wintun.dll"
                    try:
                        out.write_bytes(zf.read(member))
                    except PermissionError:
                        out = target_dir / "wintun.dll"
                        out.write_bytes(zf.read(member))
                    wintun = out
                    break
        if not wintun:
            raise core.CLIError("Не удалось извлечь wintun.dll из архива.")
    elif wintun.parent != tun2socks.parent:
        dest = tun2socks.parent / "wintun.dll"
        if not dest.exists():
            try:
                shutil.copy2(wintun, dest)
                wintun = dest
            except OSError:
                pass
    result["wintun"] = wintun
    return result


def pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    if core.IS_WINDOWS:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False


def read_pid(path: pathlib.Path) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (FileNotFoundError, ValueError, OSError):
        return 0


def _write_pid(path: pathlib.Path, pid: int) -> None:
    core.ensure_dirs()
    path.write_text(str(pid), encoding="utf-8")
    if not core.IS_WINDOWS:
        try:
            path.chmod(0o600)
        except OSError:
            pass


def _popen_kwargs() -> dict[str, Any]:
    if core.IS_WINDOWS:
        return {
            "creationflags": _CREATE_NO_WINDOW | _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP,
            "close_fds": True,
        }
    return {"start_new_session": True, "close_fds": True}


def stop_pid(path: pathlib.Path) -> None:
    pid = read_pid(path)
    if pid_alive(pid):
        if core.IS_WINDOWS:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
                check=False,
            )
        else:
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                try:
                    os.kill(pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass
        for _ in range(30):
            if not pid_alive(pid):
                break
            time.sleep(0.1)
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _run_hidden(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=_CREATE_NO_WINDOW,
        check=False,
    )


def _log_line(message: str) -> None:
    try:
        core.ensure_dirs()
        with core.LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(f"[{datetime.now().isoformat(timespec='seconds')}] {message}\n")
    except OSError:
        pass


def _default_windows_route() -> dict[str, Any]:
    ps_script = (
        "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 "
        f"| Where-Object {{ $_.InterfaceAlias -ne '{TUN_ADAPTER_NAME}' -and $_.NextHop -ne '0.0.0.0' }} "
        "| Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; "
        "if (-not $r) { exit 1 }; "
        "$a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex; "
        "@{ InterfaceIndex = $r.InterfaceIndex; InterfaceAlias = $a.Name; NextHop = $r.NextHop } | ConvertTo-Json -Compress"
    )
    proc = _run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=15)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise core.CLIError("Не удалось определить основной сетевой шлюз Windows.")
    try:
        return json.loads(proc.stdout.strip())
    except json.JSONDecodeError as error:
        raise core.CLIError("Некорректный ответ Windows при поиске шлюза.") from error


def _wait_tun_adapter(timeout: float = 15.0) -> int | None:
    ps_script = (
        f"$a = Get-NetAdapter -Name '{TUN_ADAPTER_NAME}' -ErrorAction SilentlyContinue; "
        "if ($a) { $a.ifIndex }"
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = _run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=10)
        text = proc.stdout.strip()
        if text.isdigit():
            return int(text)
        time.sleep(0.4)
    return None


def _setup_windows_tun_routes(bypass_ips: list[str], default_route: dict[str, Any]) -> None:
    if_index = _wait_tun_adapter(timeout=15.0)
    if if_index is None:
        raise core.CLIError(f"Адаптер {TUN_ADAPTER_NAME} не появился. Проверьте {core.LOG_FILE}")

    # Configure IP and DNS on the Wintun adapter
    _run_hidden(
        [
            "netsh", "interface", "ipv4", "set", "address",
            f"name={TUN_ADAPTER_NAME}", "source=static",
            f"addr={TUN_ADDRESS}", "mask=255.255.255.252",
        ]
    )
    _run_hidden(
        [
            "netsh", "interface", "ipv4", "set", "dnsservers",
            f"name={TUN_ADAPTER_NAME}", "source=static", f"address={TUN_DNS[0]}", "register=none",
        ]
    )
    _run_hidden(
        [
            "netsh", "interface", "ipv4", "add", "dnsservers",
            f"name={TUN_ADAPTER_NAME}", f"address={TUN_DNS[1]}", "index=2",
        ]
    )

    gateway = str(default_route["NextHop"])
    phys_idx = str(default_route["InterfaceIndex"])

    # Bypass routes for VPN server IPs and API host via physical gateway
    applied_bypass: list[str] = []
    for ip in bypass_ips:
        _run_hidden(["route", "delete", ip])
        res = _run_hidden(["route", "add", ip, "mask", "255.255.255.255", gateway, "metric", "1", "if", phys_idx])
        if res.returncode == 0:
            applied_bypass.append(ip)

    # Save state immediately so rollback always works
    core.secure_json(
        core.TUN_STATE_FILE,
        {
            "adapter": TUN_ADAPTER_NAME,
            "if_index": if_index,
            "physical_gateway": gateway,
            "physical_if_index": int(default_route["InterfaceIndex"]),
            "physical_if_alias": default_route["InterfaceAlias"],
            "bypass_ips": applied_bypass,
        },
    )

    # Split default route (0.0.0.0/1 + 128.0.0.0/1) beats 0.0.0.0/0 cleanly without deleting it
    for prefix, mask in (("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")):
        _run_hidden(["route", "delete", prefix, "mask", mask])
        res = _run_hidden(["route", "add", prefix, "mask", mask, TUN_GATEWAY, "metric", "1", "if", str(if_index)])
        if res.returncode != 0:
            teardown_tun()
            raise core.CLIError(f"Не удалось добавить маршрут {prefix}/1 через TUN: {res.stderr.strip() or res.stdout.strip()}")


def teardown_tun() -> None:
    state = core.read_json(core.TUN_STATE_FILE, {}) or {}
    if core.IS_WINDOWS:
        # Always try removing split default routes even if state file is missing
        _run_hidden(["route", "delete", "0.0.0.0", "mask", "128.0.0.0"])
        _run_hidden(["route", "delete", "128.0.0.0", "mask", "128.0.0.0"])
        for ip in state.get("bypass_ips", []):
            _run_hidden(["route", "delete", str(ip)])
    stop_pid(core.TUN2SOCKS_PID)
    try:
        core.TUN_STATE_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def start_xray(xray_path: pathlib.Path, config: dict[str, Any]) -> None:
    core.ensure_dirs()
    stop_pid(core.XRAY_PID)
    core.secure_json(core.XRAY_CONFIG, config)
    log = core.LOG_FILE.open("ab", buffering=0)
    try:
        process = subprocess.Popen(
            [str(xray_path), "run", "-c", str(core.XRAY_CONFIG)],
            stdout=log,
            stderr=log,
            **_popen_kwargs(),
        )
    finally:
        log.close()
    _write_pid(core.XRAY_PID, process.pid)
    time.sleep(1.5)
    if process.poll() is not None:
        raise core.CLIError(f"Xray завершился с кодом {process.returncode}. Смотрите {core.LOG_FILE}")


def start_tun2socks(tun2socks_path: pathlib.Path, socks_host: str, socks_port: int, default_route: dict[str, Any]) -> None:
    stop_pid(core.TUN2SOCKS_PID)
    log = core.LOG_FILE.open("ab", buffering=0)
    cmd = [
        str(tun2socks_path),
        "-device", f"wintun://{TUN_ADAPTER_NAME}",
        "-proxy", f"socks5://{socks_host}:{socks_port}",
        "-interface", str(default_route["InterfaceAlias"]),
        "-loglevel", "warn",
    ]
    try:
        process = subprocess.Popen(cmd, stdout=log, stderr=log, **_popen_kwargs())
    finally:
        log.close()
    _write_pid(core.TUN2SOCKS_PID, process.pid)
    time.sleep(1.0)
    if process.poll() is not None:
        raise core.CLIError(f"tun2socks завершился с кодом {process.returncode}. Смотрите {core.LOG_FILE}")


def watchdog_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "__watchdog"]
    return [sys.executable, str(app_base_dir() / "main.py"), "__watchdog"]


def start_watchdog() -> None:
    stop_pid(core.WATCHDOG_PID)
    core.ensure_dirs()
    log = core.LOG_FILE.open("ab", buffering=0)
    try:
        process = subprocess.Popen(
            watchdog_command(),
            stdout=log,
            stderr=log,
            env=os.environ.copy(),
            **_popen_kwargs(),
        )
    finally:
        log.close()
    _write_pid(core.WATCHDOG_PID, process.pid)


def connect_location(
    location: dict[str, Any],
    server: dict[str, Any],
    *,
    mode: str | None = None,
    manage_watchdog: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    effective_mode = (mode or core.settings()["mode"]).lower()
    if effective_mode == "tun" and core.IS_WINDOWS and not is_admin():
        raise core.CLIError(
            "Для системного VPN (TUN) нужны права администратора. "
            "Запустите приложение от имени администратора или выберите режим SOCKS5."
        )

    raw_config = core.decrypt_config(server)
    config, socks_host, socks_port = core.ensure_socks_inbound(raw_config)
    deps = ensure_windows_deps(need_tun=(effective_mode == "tun" and core.IS_WINDOWS), progress=progress)

    if effective_mode == "tun" and core.IS_WINDOWS:
        # Check if we can reuse existing TUN adapter seamlessly during autorenew
        prev_tun = core.read_json(core.TUN_STATE_FILE, {}) or {}
        bypass_ips = core.extract_bypass_ipv4s(config, server)
        reuse_tun = (
            not manage_watchdog
            and pid_alive(read_pid(core.TUN2SOCKS_PID))
            and set(bypass_ips).issubset(set(prev_tun.get("bypass_ips", [])))
        )

        if progress:
            progress("Запуск Xray...")
        start_xray(deps["xray"], config)

        if not reuse_tun:
            if progress:
                progress("Настройка системного TUN...")
            teardown_tun()
            default_route = _default_windows_route()
            start_tun2socks(deps["tun2socks"], socks_host, socks_port, default_route)
            try:
                _setup_windows_tun_routes(bypass_ips, default_route)
            except Exception:
                teardown_tun()
                stop_pid(core.XRAY_PID)
                raise
    else:
        teardown_tun()
        if progress:
            progress("Запуск Xray (SOCKS5)...")
        start_xray(deps["xray"], config)

    state = {
        "location_id": location["id"],
        "code": location["code"],
        "name": location["name"],
        "city": location["city_name"],
        "server_id": server["id"],
        "is_patron_only": bool(server.get("is_patron_only")),
        "connected_at": time.time(),
        "mode": effective_mode,
        "proxy": [socks_host, socks_port],
    }
    core.secure_json(core.STATE_FILE, state)

    if manage_watchdog:
        if core.settings()["enabled"]:
            start_watchdog()
        else:
            stop_pid(core.WATCHDOG_PID)

    _log_line(f"Connected: {location['code']} / {location['city_name']} server={server['id']} mode={effective_mode}")
    return state


def connect_saved(
    *,
    mode: str | None = None,
    manage_watchdog: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    state = core.read_json(core.STATE_FILE)
    if not state:
        raise core.CLIError("Последнее подключение не сохранено. Сначала выберите локацию.")
    location = core.find_location(core.load_locations(), str(state["location_id"]))
    server = core.choose_server(location, int(state["server_id"]), include_offline=True)
    return connect_location(location, server, mode=mode or state.get("mode"), manage_watchdog=manage_watchdog, progress=progress)


def disconnect() -> None:
    stop_pid(core.WATCHDOG_PID)
    teardown_tun()
    stop_pid(core.XRAY_PID)
    _log_line("Disconnected")


def current_status() -> dict[str, Any]:
    xray_up = pid_alive(read_pid(core.XRAY_PID))
    tun_up = pid_alive(read_pid(core.TUN2SOCKS_PID))
    watchdog_up = pid_alive(read_pid(core.WATCHDOG_PID))
    state = core.read_json(core.STATE_FILE, {}) or {}
    mode = state.get("mode") or core.settings()["mode"]
    connected = (xray_up and tun_up) if (mode == "tun" and core.IS_WINDOWS) else xray_up
    return {
        "connected": connected,
        "xray_running": xray_up,
        "tun_running": tun_up,
        "watchdog_running": watchdog_up,
        "mode": mode,
        "state": state,
        "settings": core.settings(),
    }


def run_watchdog() -> None:
    _log_line("Watchdog started")
    while True:
        current = core.settings()
        if not current["enabled"]:
            _log_line("Watchdog stopped (disabled)")
            return
        state = core.read_json(core.STATE_FILE)
        if not state:
            time.sleep(10)
            continue
        remaining = float(state["connected_at"]) + current["interval_seconds"] - time.time()
        if remaining > 0:
            time.sleep(min(30, max(1, remaining)))
            continue
        try:
            connect_saved(manage_watchdog=False)
        except Exception as error:
            _log_line(f"autorenew error: {error}")
            time.sleep(60)
