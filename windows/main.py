"""Single entry point for VPN MIR (Windows & Linux).

- No arguments -> opens the compact GUI window (with system tray).
- Any CLI arguments -> runs the CLI command (e.g. `vpnmir c BY`, `vpnmir s`).
"""

from __future__ import annotations

import sys

import vpnmir_core as core


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        from vpnmir_gui import run_gui

        return run_gui()

    from vpnmir_cli import run_cli

    try:
        return run_cli(args)
    except (core.CLIError, ValueError, IndexError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
