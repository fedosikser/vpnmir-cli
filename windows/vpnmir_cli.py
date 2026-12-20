"""CLI commands for VPN MIR (Windows & Linux), preserving all short aliases."""

from __future__ import annotations

import getpass
from datetime import datetime

import vpnmir_core as core
import vpnmir_runtime as runtime


def _print_renew_status(status: dict) -> None:
    current = status["settings"]
    watchdog_running = status["watchdog_running"]
    print(f"Autorenew: {'включён' if current['enabled'] else 'выключен'}")
    print(f"Интервал: {current['interval_seconds'] // 60} мин.")
    print(f"Watchdog: {'работает' if watchdog_running else 'не запущен'}")
    state = status["state"]
    if current["enabled"] and watchdog_running and state:
        next_run = datetime.fromtimestamp(float(state["connected_at"]) + current["interval_seconds"])
        print(f"Следующее обновление: {next_run:%d.%m.%Y %H:%M:%S}")


def usage() -> None:
    print(
        """VPN MIR CLI 2.2 (Windows & Linux)

  vpnmir                                 открыть графическое окно (GUI)
  vpnmir i|login                         настроить аккаунт (скрытый ввод)
  vpnmir c|connect [локация] [--server ID] [--try-offline] [--tun|--socks]
  vpnmir d|disconnect
  vpnmir s|status
  vpnmir l|locations [--refresh]
  vpnmir v|servers <локация>
  vpnmir a|activation [--refresh]
  vpnmir t|token [--refresh]
  vpnmir r|autorenew [MINUTES]|on|off|status
  vpnmir m|mode [tun|socks]
  vpnmir h|help

По умолчанию на Windows используется полный системный VPN (TUN / Wintun).
Autorenew включён по умолчанию (59 минут).
"""
    )


def run_cli(argv: list[str]) -> int:
    core.ensure_dirs()
    command = argv[0] if argv else "help"

    if command in ("help", "h", "-h", "--help"):
        usage()
    elif command in ("login", "i"):
        value = getpass.getpass("Номер аккаунта VPN MIR (ввод скрыт): ").strip()
        core.save_account_and_login(value)
        print("Аккаунт сохранён локально.")
    elif command in ("locations", "list", "l"):
        for row in sorted(core.load_locations("--refresh" in argv), key=lambda item: item["id"]):
            online = sum(item.get("is_online") is not False for item in row["servers"])
            secret = "⚡" if any(item.get("is_patron_only") for item in row["servers"]) else " "
            print(
                f"{row['id']:3}  {row['code']:<3} {secret} "
                f"{row['name']} / {row['city_name']}  {online}/{len(row['servers'])} online"
            )
        print("⚡ — секретные серверы, доступные по подписке")
    elif command in ("servers", "v"):
        if len(argv) < 2:
            raise core.CLIError("Укажите код, ID или название локации.")
        location = core.find_location(core.load_locations(), argv[1])
        print(f"{location['name']} / {location['city_name']}:")
        for server in sorted(location["servers"], key=lambda item: item["id"]):
            print(
                f"  {server['id']:5}  {'⚡' if server.get('is_patron_only') else ' '} "
                f"{'offline*' if server.get('is_online') is False else 'online':<8} "
                f"load={server.get('load', -1)}"
            )
    elif command in ("connect", "start", "c"):
        query, server_id, try_offline, mode_override = core.parse_connect_args(argv[1:])
        if query is None:
            state = runtime.connect_saved(mode=mode_override, progress=lambda m: print(m, flush=True))
        else:
            location = core.find_location(core.load_locations(), query)
            server = core.choose_server(location, server_id, include_offline=try_offline)
            state = runtime.connect_location(location, server, mode=mode_override, progress=lambda m: print(m, flush=True))
        secret = " ⚡" if state.get("is_patron_only") else ""
        print(f"Подключено ({state['mode'].upper()}): {state['name']} / {state['city']}, сервер {state['server_id']}{secret}")
        if state.get("proxy"):
            print(f"SOCKS5: {state['proxy'][0]}:{state['proxy'][1]}")
    elif command in ("disconnect", "stop", "d"):
        runtime.disconnect()
        print("VPN MIR отключён.")
    elif command in ("status", "s"):
        status = runtime.current_status()
        label = "подключён" if status["connected"] else "отключён"
        print(f"VPN MIR ({status['mode'].upper()}): {label}")
        state = status["state"]
        if state:
            print(f"Выбрано: {state.get('name')} / {state.get('city')}, сервер {state.get('server_id')}")
            if state.get("proxy"):
                print(f"SOCKS5: {state['proxy'][0]}:{state['proxy'][1]}")
        _print_renew_status(status)
    elif command in ("activation", "account", "a"):
        info, source = core.fetch_account_info(refresh="--refresh" in argv)
        for line in core.format_account_lines(info, source):
            print(line)
    elif command in ("token", "t"):
        print(core.login(force="--refresh" in argv))
    elif command in ("mode", "m"):
        current = core.settings()
        if len(argv) < 2:
            print(f"Текущий режим: {current['mode'].upper()}")
        else:
            new_mode = argv[1].lower()
            if new_mode not in ("tun", "socks"):
                raise core.CLIError("Использование: vpnmir mode tun|socks")
            current["mode"] = new_mode
            core.save_settings(current)
            print(f"Режим изменён на: {new_mode.upper()}")
    elif command in ("autorenew", "renew", "r"):
        action = argv[1] if len(argv) > 1 else "status"
        if action.isdecimal():
            minutes = int(action)
            if not 1 <= minutes <= 10_080:
                raise core.CLIError("Интервал должен быть от 1 до 10080 минут.")
            current = core.settings()
            current["enabled"] = True
            current["interval_seconds"] = minutes * 60
            core.save_settings(current)
            if runtime.current_status()["connected"]:
                runtime.start_watchdog()
            print(f"Autorenew включён: обновление каждые {minutes} мин.")
        elif action in ("on", "enable"):
            current = core.settings()
            current["enabled"] = True
            core.save_settings(current)
            if runtime.current_status()["connected"]:
                runtime.start_watchdog()
            print(f"Autorenew включён: обновление каждые {current['interval_seconds'] // 60} мин.")
        elif action in ("off", "disable"):
            current = core.settings()
            current["enabled"] = False
            core.save_settings(current)
            runtime.stop_pid(core.WATCHDOG_PID)
            print("Autorenew выключен.")
        elif action in ("status", "s"):
            _print_renew_status(runtime.current_status())
        else:
            raise core.CLIError("Использование: vpnmir r [MINUTES]|on|off|status")
    elif command == "__watchdog":
        runtime.run_watchdog()
    else:
        raise core.CLIError(f"Неизвестная команда «{command}». Выполните: vpnmir h")
    return 0
