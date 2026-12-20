"""Compact Tkinter GUI + system tray for VPN MIR on Windows (and Linux)."""

from __future__ import annotations

import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, simpledialog, ttk
from typing import Any

import vpnmir_core as core
import vpnmir_runtime as runtime

try:
    import pystray
    from PIL import Image, ImageDraw

    HAS_TRAY = True
except Exception:
    HAS_TRAY = False


BG = "#14181F"
CARD = "#1D232E"
TEXT = "#EEF2F7"
MUTED = "#94A3B8"
GREEN = "#22C55E"
RED = "#EF4444"
ACCENT = "#3B82F6"


def _make_tray_icon(connected: bool) -> Any:
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    color = (34, 197, 94, 255) if connected else (100, 116, 139, 255)
    draw.ellipse((6, 6, 58, 58), fill=color)
    draw.ellipse((20, 20, 44, 44), fill=(20, 24, 31, 255))
    return img


class VPNMirApp:
    def __init__(self) -> None:
        core.ensure_dirs()
        self.root = tk.Tk()
        self.root.title("VPN MIR")
        self.root.geometry("390x540")
        self.root.resizable(False, False)
        self.root.configure(bg=BG)

        self.locations: list[dict[str, Any]] = []
        self.location_map: dict[str, dict[str, Any]] = {}
        self.server_map: dict[str, int | None] = {}
        self.busy = False
        self.tray_icon: Any = None
        self.quitting = False

        self.status_var = tk.StringVar(value="Проверка...")
        self.sub_var = tk.StringVar(value="")
        self.hint_var = tk.StringVar(value="")
        self.loc_var = tk.StringVar()
        self.srv_var = tk.StringVar(value="Авто (меньше нагрузка)")
        self.mode_var = tk.StringVar(value=core.settings()["mode"])
        self.renew_var = tk.BooleanVar(value=core.settings()["enabled"])
        self.interval_var = tk.StringVar(value=str(core.settings()["interval_seconds"] // 60))
        self.account_var = tk.StringVar(value="Аккаунт не настроен")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._setup_tray()
        self._load_initial_data()
        self._poll_status()

    def _build_ui(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TCombobox", fieldbackground="#27303F", background="#27303F", foreground=TEXT)

        pad = {"padx": 16, "pady": 6}

        # Header
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=16, pady=(16, 6))
        tk.Label(header, text="VPN MIR", font=("Segoe UI", 16, "bold"), bg=BG, fg=TEXT).pack(side="left")
        self.dot_label = tk.Label(header, text="●", font=("Segoe UI", 14), bg=BG, fg=MUTED)
        self.dot_label.pack(side="right", padx=(6, 0))
        tk.Label(header, textvariable=self.status_var, font=("Segoe UI", 10, "bold"), bg=BG, fg=TEXT).pack(side="right")

        # Main action card
        action_card = tk.Frame(self.root, bg=CARD, bd=0, highlightthickness=0)
        action_card.pack(fill="x", **pad)
        self.connect_btn = tk.Button(
            action_card,
            text="Подключиться",
            font=("Segoe UI", 12, "bold"),
            bg=ACCENT,
            fg="white",
            activebackground="#2563EB",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            height=2,
            command=self._toggle_connect,
        )
        self.connect_btn.pack(fill="x", padx=14, pady=(14, 6))
        tk.Label(action_card, textvariable=self.sub_var, font=("Segoe UI", 9), bg=CARD, fg=MUTED).pack(pady=(0, 10))

        # Location & Server card
        loc_card = tk.Frame(self.root, bg=CARD)
        loc_card.pack(fill="x", **pad)
        top_row = tk.Frame(loc_card, bg=CARD)
        top_row.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(top_row, text="Локация", font=("Segoe UI", 9, "bold"), bg=CARD, fg=TEXT).pack(side="left")
        tk.Button(
            top_row,
            text="↻ Обновить",
            font=("Segoe UI", 8),
            bg="#27303F",
            fg=TEXT,
            relief="flat",
            cursor="hand2",
            command=lambda: self._load_locations_async(refresh=True),
        ).pack(side="right")

        self.loc_combo = ttk.Combobox(loc_card, textvariable=self.loc_var, state="readonly")
        self.loc_combo.pack(fill="x", padx=12, pady=(0, 8))
        self.loc_combo.bind("<<ComboboxSelected>>", self._on_location_selected)

        tk.Label(loc_card, text="Сервер", font=("Segoe UI", 9, "bold"), bg=CARD, fg=TEXT).pack(anchor="w", padx=12, pady=(0, 4))
        self.srv_combo = ttk.Combobox(loc_card, textvariable=self.srv_var, state="readonly")
        self.srv_combo.pack(fill="x", padx=12, pady=(0, 10))

        # Mode card
        mode_card = tk.Frame(self.root, bg=CARD)
        mode_card.pack(fill="x", **pad)
        tk.Label(mode_card, text="Режим подключения", font=("Segoe UI", 9, "bold"), bg=CARD, fg=TEXT).pack(anchor="w", padx=12, pady=(8, 4))
        mode_row = tk.Frame(mode_card, bg=CARD)
        mode_row.pack(fill="x", padx=12, pady=(0, 8))
        for label, value in (("Весь трафик (TUN)", "tun"), ("Только SOCKS5", "socks")):
            tk.Radiobutton(
                mode_row,
                text=label,
                variable=self.mode_var,
                value=value,
                bg=CARD,
                fg=TEXT,
                selectcolor="#27303F",
                activebackground=CARD,
                activeforeground=TEXT,
                command=self._save_mode,
            ).pack(side="left", padx=(0, 12))

        # Autorenew card
        renew_card = tk.Frame(self.root, bg=CARD)
        renew_card.pack(fill="x", **pad)
        renew_row = tk.Frame(renew_card, bg=CARD)
        renew_row.pack(fill="x", padx=12, pady=8)
        tk.Checkbutton(
            renew_row,
            text="Autorenew (мин):",
            variable=self.renew_var,
            bg=CARD,
            fg=TEXT,
            selectcolor="#27303F",
            activebackground=CARD,
            activeforeground=TEXT,
            command=self._save_renew,
        ).pack(side="left")
        tk.Entry(
            renew_row,
            textvariable=self.interval_var,
            width=5,
            bg="#27303F",
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
        ).pack(side="left", padx=6)
        tk.Button(
            renew_row,
            text="Применить",
            font=("Segoe UI", 8),
            bg="#27303F",
            fg=TEXT,
            relief="flat",
            cursor="hand2",
            command=self._save_renew,
        ).pack(side="right")
        tk.Label(renew_card, textvariable=self.hint_var, font=("Segoe UI", 8), bg=CARD, fg=MUTED).pack(anchor="w", padx=12, pady=(0, 8))

        # Account card
        acc_card = tk.Frame(self.root, bg=CARD)
        acc_card.pack(fill="x", **pad)
        tk.Label(acc_card, textvariable=self.account_var, font=("Segoe UI", 9), bg=CARD, fg=TEXT).pack(anchor="w", padx=12, pady=(8, 4))
        btn_row = tk.Frame(acc_card, bg=CARD)
        btn_row.pack(fill="x", padx=12, pady=(0, 10))
        tk.Button(
            btn_row,
            text="Вход / Сменить аккаунт",
            font=("Segoe UI", 9),
            bg="#27303F",
            fg=TEXT,
            relief="flat",
            cursor="hand2",
            command=self._login_dialog,
        ).pack(side="left")
        tk.Button(
            btn_row,
            text="Копировать токен",
            font=("Segoe UI", 9),
            bg="#27303F",
            fg=TEXT,
            relief="flat",
            cursor="hand2",
            command=self._copy_token,
        ).pack(side="right")

    def _setup_tray(self) -> None:
        if not HAS_TRAY:
            return
        menu = pystray.Menu(
            pystray.MenuItem("Открыть", lambda: self.root.after(0, self._show_window), default=True),
            pystray.MenuItem("Подкл. / Откл.", lambda: self.root.after(0, self._toggle_connect)),
            pystray.MenuItem("Выйти (отключить VPN)", lambda: self.root.after(0, self._quit_app)),
        )
        self.tray_icon = pystray.Icon("vpnmir", _make_tray_icon(False), "VPN MIR", menu)
        threading.Thread(target=self.tray_icon.run, daemon=True).start()

    def _show_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _on_close(self) -> None:
        if HAS_TRAY and self.tray_icon is not None:
            self.root.withdraw()
        else:
            self._quit_app()

    def _quit_app(self) -> None:
        if self.quitting:
            return
        self.quitting = True
        try:
            runtime.disconnect()
        except Exception:
            pass
        if self.tray_icon is not None:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
        self.root.destroy()

    def _load_initial_data(self) -> None:
        self._load_locations_async(refresh=False)
        self._refresh_account_async(refresh=False)

    def _load_locations_async(self, refresh: bool = False) -> None:
        def worker() -> None:
            try:
                rows = sorted(core.load_locations(refresh=refresh), key=lambda item: item["id"])
                self.root.after(0, lambda: self._populate_locations(rows))
            except Exception as error:
                self.root.after(0, lambda: self.sub_var.set(f"Ошибка загрузки: {error}"))

        threading.Thread(target=worker, daemon=True).start()

    def _populate_locations(self, rows: list[dict[str, Any]]) -> None:
        self.locations = rows
        self.location_map.clear()
        labels: list[str] = []
        saved = core.read_json(core.STATE_FILE, {}) or {}
        selected_label = ""
        for row in rows:
            online = sum(s.get("is_online") is not False for s in row["servers"])
            secret = " ⚡" if any(s.get("is_patron_only") for s in row["servers"]) else ""
            label = f"{row['code']}{secret}  {row['name']} / {row['city_name']} ({online}/{len(row['servers'])})"
            self.location_map[label] = row
            labels.append(label)
            if saved.get("location_id") == row["id"]:
                selected_label = label
        self.loc_combo["values"] = labels
        if selected_label:
            self.loc_var.set(selected_label)
        elif labels and not self.loc_var.get():
            self.loc_var.set(labels[0])
        self._on_location_selected()

    def _on_location_selected(self, _event: Any = None) -> None:
        loc = self.location_map.get(self.loc_var.get())
        self.server_map = {"Авто (меньше нагрузка)": None}
        values = ["Авто (меньше нагрузка)"]
        if loc:
            for s in sorted(loc["servers"], key=lambda item: item["id"]):
                secret = " ⚡" if s.get("is_patron_only") else ""
                state = "offline" if s.get("is_online") is False else "online"
                label = f"#{s['id']}{secret}  {state}  load={s.get('load', -1)}"
                self.server_map[label] = int(s["id"])
                values.append(label)
        self.srv_combo["values"] = values
        self.srv_var.set(values[0])

    def _refresh_account_async(self, refresh: bool = False) -> None:
        if not core.has_account():
            self.account_var.set("Аккаунт не настроен — нажмите «Вход»")
            return

        def worker() -> None:
            try:
                info, _src = core.fetch_account_info(refresh=refresh)
                active = "активна" if info.get("has_active_access") else "неактивна"
                paid = core.format_paid_until(info.get("paid_until"))
                text = f"Подписка: {active}" + (f" (до {paid})" if paid else "")
                self.root.after(0, lambda: self.account_var.set(text))
            except Exception:
                self.root.after(0, lambda: self.account_var.set("Аккаунт настроен (нет связи с API)"))

        threading.Thread(target=worker, daemon=True).start()

    def _login_dialog(self) -> None:
        value = simpledialog.askstring("Вход в VPN MIR", "Введите номер аккаунта (скрытый ввод):", show="•", parent=self.root)
        if not value:
            return

        def worker() -> None:
            try:
                core.save_account_and_login(value)
                self.root.after(0, lambda: messagebox.showinfo("VPN MIR", "Аккаунт сохранён и авторизован."))
                self._refresh_account_async(refresh=True)
            except Exception as error:
                self.root.after(0, lambda: messagebox.showerror("Ошибка входа", str(error)))

        threading.Thread(target=worker, daemon=True).start()

    def _copy_token(self) -> None:
        def worker() -> None:
            try:
                token = core.login()
                self.root.after(0, lambda: self._set_clipboard(token))
            except Exception as error:
                self.root.after(0, lambda: messagebox.showerror("Ошибка", str(error)))

        threading.Thread(target=worker, daemon=True).start()

    def _set_clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        messagebox.showinfo("VPN MIR", "Токен скопирован в буфер обмена.")

    def _save_mode(self) -> None:
        current = core.settings()
        current["mode"] = self.mode_var.get()
        core.save_settings(current)

    def _save_renew(self) -> None:
        raw = self.interval_var.get().strip()
        if not raw.isdecimal() or not (1 <= int(raw) <= 10_080):
            messagebox.showerror("Autorenew", "Интервал должен быть от 1 до 10080 минут.")
            return
        current = core.settings()
        current["enabled"] = bool(self.renew_var.get())
        current["interval_seconds"] = int(raw) * 60
        core.save_settings(current)
        if runtime.current_status()["connected"]:
            if current["enabled"]:
                runtime.start_watchdog()
            else:
                runtime.stop_pid(core.WATCHDOG_PID)
        self._poll_status(reschedule=False)

    def _toggle_connect(self) -> None:
        if self.busy:
            return
        st = runtime.current_status()
        if st["connected"]:
            self.busy = True
            self.connect_btn.config(state="disabled", text="Отключение...")

            def stop_worker() -> None:
                try:
                    runtime.disconnect()
                finally:
                    self.root.after(0, self._finish_action)

            threading.Thread(target=stop_worker, daemon=True).start()
            return

        loc = self.location_map.get(self.loc_var.get())
        if not loc:
            messagebox.showwarning("VPN MIR", "Сначала выберите локацию.")
            return
        mode = self.mode_var.get()
        if mode == "tun" and core.IS_WINDOWS and not runtime.is_admin():
            answer = messagebox.askyesno(
                "Нужны права администратора",
                "Для полного системного VPN (TUN) нужны права администратора.\n\nПерезапустить VPN MIR от имени администратора?",
            )
            if answer and runtime.relaunch_as_admin([]):
                self._quit_app()
            return

        requested_server = self.server_map.get(self.srv_var.get())
        self.busy = True
        self.connect_btn.config(state="disabled", text="Подключение...")

        def start_worker() -> None:
            try:
                server = core.choose_server(loc, requested_server, include_offline=False)
                runtime.connect_location(
                    loc,
                    server,
                    mode=mode,
                    progress=lambda msg: self.root.after(0, lambda m=msg: self.sub_var.set(m)),
                )
                self.root.after(0, self._finish_action)
            except Exception as error:
                self.root.after(0, lambda e=error: self._finish_action(error=str(e)))

        threading.Thread(target=start_worker, daemon=True).start()

    def _finish_action(self, error: str | None = None) -> None:
        self.busy = False
        self.connect_btn.config(state="normal")
        if error:
            messagebox.showerror("VPN MIR", error)
        self._poll_status(reschedule=False)

    def _poll_status(self, reschedule: bool = True) -> None:
        if self.quitting:
            return
        st = runtime.current_status()
        connected = st["connected"]
        if not self.busy:
            if connected:
                self.status_var.set(f"Подключён ({st['mode'].upper()})")
                self.dot_label.config(fg=GREEN)
                self.connect_btn.config(text="Отключиться", bg=RED, activebackground="#DC2626")
                state = st["state"]
                if state:
                    proxy = state.get("proxy")
                    proxy_text = f" • SOCKS5 {proxy[0]}:{proxy[1]}" if proxy else ""
                    self.sub_var.set(f"{state.get('name')} / {state.get('city')} #{state.get('server_id')}{proxy_text}")
            else:
                self.status_var.set("Отключён")
                self.dot_label.config(fg=MUTED)
                self.connect_btn.config(text="Подключиться", bg=ACCENT, activebackground="#2563EB")
                if core.IS_WINDOWS and self.mode_var.get() == "tun" and not runtime.is_admin():
                    self.sub_var.set("TUN потребует перезапуск от имени администратора")
                else:
                    self.sub_var.set("Готов к подключению")

        if st["settings"]["enabled"] and st["watchdog_running"] and st["state"]:
            next_run = datetime.fromtimestamp(float(st["state"]["connected_at"]) + st["settings"]["interval_seconds"])
            self.hint_var.set(f"Следующее обновление: {next_run:%d.%m %H:%M}")
        elif st["settings"]["enabled"]:
            self.hint_var.set(f"Включён (каждые {st['settings']['interval_seconds'] // 60} мин.)")
        else:
            self.hint_var.set("Выключен")

        if self.tray_icon is not None:
            try:
                self.tray_icon.icon = _make_tray_icon(connected)
            except Exception:
                pass

        if reschedule:
            self.root.after(2000, self._poll_status)

    def run(self) -> None:
        self.root.mainloop()


def run_gui() -> int:
    VPNMirApp().run()
    return 0
