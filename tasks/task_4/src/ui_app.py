"""Minimal Android-style Tkinter UI for the Secure SPTP Client."""

from __future__ import annotations

import asyncio
import threading
import tkinter as tk
from tkinter import ttk
from typing import Optional

from tasks.task_4.src.secure_client import ClientEvent, SecureSPTPClient


class ClientUIApp:
    """Compact mobile-shaped GUI showing connection status, mode, commands, and audit log."""

    def __init__(self, host: str, port: int, device_id: bytes, psk: bytes) -> None:
        self.root = tk.Tk()
        self.root.title("SPTP Android Client (Lab 4.2)")
        self.root.geometry("420x640")
        self.root.resizable(False, False)

        self.host_var = tk.StringVar(value=host)
        self.port_var = tk.StringVar(value=str(port))
        self.status_var = tk.StringVar(value="DISCONNECTED")
        self.mode_var = tk.StringVar(value="MODE_NORMAL")
        self.interval_var = tk.StringVar(value="1000 ms")
        self.last_cmd_var = tk.StringVar(value="—")
        self.audit_var = tk.StringVar(value="Audit: OK (0)")
        self.telemetry_var = tk.StringVar(value="T: — | H: — | P: — | Bat: —")

        self.client = SecureSPTPClient(
            device_id=device_id,
            psk=psk,
            server_host=host,
            server_port=port,
            on_event=self._on_client_event,
        )

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._running = False

        self._build_layout()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_layout(self) -> None:
        pad = {"padx": 10, "pady": 4}

        conn_frame = ttk.LabelFrame(self.root, text="Connection")
        conn_frame.pack(fill="x", **pad)
        ttk.Label(conn_frame, text="Host:").grid(row=0, column=0, sticky="w", padx=4, pady=2)
        ttk.Entry(conn_frame, textvariable=self.host_var, width=18).grid(row=0, column=1, padx=4, pady=2)
        ttk.Label(conn_frame, text="Port:").grid(row=0, column=2, sticky="w", padx=4, pady=2)
        ttk.Entry(conn_frame, textvariable=self.port_var, width=7).grid(row=0, column=3, padx=4, pady=2)

        btn_frame = ttk.Frame(conn_frame)
        btn_frame.grid(row=1, column=0, columnspan=4, pady=6)
        self.connect_btn = ttk.Button(btn_frame, text="Connect & Auth", command=self._start_session)
        self.connect_btn.pack(side="left", padx=4)
        self.disconnect_btn = ttk.Button(btn_frame, text="Disconnect", command=self._stop_session, state="disabled")
        self.disconnect_btn.pack(side="left", padx=4)
        ttk.Button(btn_frame, text="Verify Audit", command=self._verify_audit).pack(side="left", padx=4)

        state_frame = ttk.LabelFrame(self.root, text="Device Status")
        state_frame.pack(fill="x", **pad)
        self._add_kv_row(state_frame, 0, "Status:", self.status_var)
        self._add_kv_row(state_frame, 1, "Mode:", self.mode_var)
        self._add_kv_row(state_frame, 2, "Polling:", self.interval_var)
        self._add_kv_row(state_frame, 3, "Last Cmd:", self.last_cmd_var)
        self._add_kv_row(state_frame, 4, "Telemetry:", self.telemetry_var)
        self._add_kv_row(state_frame, 5, "Integrity:", self.audit_var)

        log_frame = ttk.LabelFrame(self.root, text="Messages & Commands")
        log_frame.pack(fill="both", expand=True, **pad)
        self.log_text = tk.Text(log_frame, height=18, wrap="word", state="disabled", font=("Consolas", 9))
        scroll = ttk.Scrollbar(log_frame, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _add_kv_row(self, parent: ttk.LabelFrame, row: int, label: str, var: tk.StringVar) -> None:
        ttk.Label(parent, text=label, font=("Segoe UI", 9, "bold")).grid(row=row, column=0, sticky="w", padx=6, pady=2)
        ttk.Label(parent, textvariable=var, wraplength=280).grid(row=row, column=1, sticky="w", padx=6, pady=2)

    def _on_client_event(self, event: ClientEvent) -> None:
        self.root.after(0, self._append_log, f"[{event.category}] {event.message}")
        self.root.after(0, self._refresh_labels)

    def _append_log(self, line: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _refresh_labels(self) -> None:
        self.status_var.set(self.client.connection_status)
        self.mode_var.set(self.client.current_mode.name)
        self.interval_var.set(f"{self.client.polling_interval_ms} ms")
        if self.client.last_command:
            self.last_cmd_var.set(self.client.last_command)
        if self.client.last_telemetry:
            t = self.client.last_telemetry
            self.telemetry_var.set(
                f"T: {t.temperature:.1f}C | H: {t.humidity:.1f}% | P: {t.pressure:.1f} | Bat: {t.battery_pct:.1f}%"
            )

    def _verify_audit(self) -> None:
        ok, idx, msg = self.client.audit.verify_integrity()
        self.audit_var.set(f"Audit: {'OK' if ok else f'BROKEN@{idx}'} ({msg})")
        self._append_log(f"[AUDIT] Integrity check: {msg}")

    def _start_session(self) -> None:
        if self._running:
            return
        self.client.server_host = self.host_var.get().strip()
        self.client.server_port = int(self.port_var.get().strip())
        self._running = True
        self.connect_btn.configure(state="disabled")
        self.disconnect_btn.configure(state="normal")
        self._worker_thread = threading.Thread(target=self._run_async_loop, daemon=True)
        self._worker_thread.start()

    def _stop_session(self) -> None:
        self._running = False
        self.connect_btn.configure(state="normal")
        self.disconnect_btn.configure(state="disabled")

    def _run_async_loop(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._session_task())
        finally:
            self._loop.close()
            self._loop = None
            self.root.after(0, self._stop_session)

    async def _session_task(self) -> None:
        try:
            await self.client.connect()
            await self.client.perform_handshake()
            while self._running:
                await self.client.send_telemetry()
                await asyncio.sleep(max(0.2, self.client.polling_interval_ms / 1000.0))
        except Exception as exc:
            self._append_log_threadsafe(f"[ERROR] {exc}")
        finally:
            await self.client.disconnect()

    def _append_log_threadsafe(self, line: str) -> None:
        self.root.after(0, self._append_log, line)

    def _on_close(self) -> None:
        self._running = False
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
