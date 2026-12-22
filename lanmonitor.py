from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
from tkinter import ttk

COLOR_UNKNOWN = "#5f6368"  # Grey: no response yet
COLOR_UP = "#1e8e3e"       # Green: connected / responded
COLOR_DOWN = "#d93025"     # Red: was connected, now not connected


@dataclass
class HostState:
    octet: int
    ip: str
    status: str = "UNKNOWN"  # UNKNOWN | UP | DOWN
    ever_up: bool = False
    rtt_ms: float | None = None
    last_seen: str | None = None


def detect_local_subnets() -> list[str]:
    """Detect active IPv4 /24 subnets on the current device."""
    subnets: list[str] = []

    if platform.system().lower() == "windows":
        try:
            proc = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                errors="ignore",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False,
            )
            current_ip: str | None = None
            for line in proc.stdout.splitlines():
                m_ip = re.search(r"(?:IPv4 Address|IP Address)[^:]*:\s*([\d.]+)", line)
                if m_ip:
                    current_ip = m_ip.group(1)
                    continue
                m_mask = re.search(r"Subnet Mask[^:]*:\s*([\d.]+)", line)
                if m_mask and current_ip:
                    mask = m_mask.group(1)
                    if not current_ip.startswith(("127.", "169.254.")):
                        try:
                            net = ipaddress.IPv4Interface(f"{current_ip}/{mask}").network
                            net_24 = ipaddress.IPv4Network(f"{net.network_address}/24", strict=False)
                            cidr = str(net_24)
                            if cidr not in subnets:
                                subnets.append(cidr)
                        except ValueError:
                            pass
                    current_ip = None
        except OSError:
            pass

    if not subnets:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
            if not ip.startswith("127."):
                subnets.append(str(ipaddress.IPv4Network(f"{ip}/24", strict=False)))
        except OSError:
            subnets.append("192.168.1.0/24")

    return subnets


def ping_ip(ip: str, timeout_ms: int = 700) -> tuple[bool, float | None]:
    """Ping a single IPv4 address once; returns (is_up, rtt_ms)."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
        flags = 0
    else:
        sec = max(1, round(timeout_ms / 1000))
        cmd = ["ping", "-c", "1", "-W", str(sec), ip]
        flags = 0

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=(timeout_ms / 1000.0) + 1.5,
            creationflags=flags,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False, None

    if proc.returncode != 0:
        return False, None

    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", proc.stdout, re.I)
    rtt = float(match.group(1)) if match else round((time.monotonic() - start) * 1000.0, 1)
    return True, rtt


class LanMonitorGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("LAN Monitor")
        self.root.configure(bg="#f4f5f7")

        self.stop_event = threading.Event()
        self.worker_thread: threading.Thread | None = None
        self.monitor_var = tk.BooleanVar(value=True)
        self.subnet_var = tk.StringVar()

        self.states: dict[int, HostState] = {}
        self.buttons: dict[int, tk.Button] = {}
        self.selected_octet: int | None = None

        self._build_ui()
        self.refresh_subnets()
        self._init_grid_for_subnet(self.subnet_var.get())

    def _build_ui(self) -> None:
        top = tk.Frame(self.root, bg="#f4f5f7", padx=8, pady=8)
        top.pack(fill="x")

        self.subnet_combo = ttk.Combobox(top, textvariable=self.subnet_var, width=24)
        self.subnet_combo.pack(side="left", padx=(0, 8))
        self.subnet_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_subnet_change())
        self.subnet_combo.bind("<Return>", lambda _e: self._on_subnet_change())

        self.refresh_btn = ttk.Button(top, text="Refresh", command=self.refresh_subnets)
        self.refresh_btn.pack(side="left", padx=4)

        self.scan_btn = ttk.Button(top, text="Scan", command=self.start_scan)
        self.scan_btn.pack(side="left", padx=4)

        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=4)

        controls = tk.Frame(self.root, bg="#f4f5f7", padx=8)
        controls.pack(fill="x")

        ttk.Checkbutton(controls, text="Monitor mode", variable=self.monitor_var).pack(side="left")
        ttk.Label(
            controls,
            text="   Select or type a /24 | 15 s cycle | 1–255",
            foreground="#444",
            background="#f4f5f7",
        ).pack(side="left", padx=8)

        self.status_var = tk.StringVar(value="Ready")
        status_bar = tk.Label(
            self.root,
            textvariable=self.status_var,
            anchor="w",
            bg="#eceff1",
            fg="#202124",
            padx=8,
            pady=4,
            font=("Segoe UI", 9),
        )
        status_bar.pack(fill="x", padx=8, pady=(6, 4))

        grid_frame = tk.Frame(self.root, bg="#f4f5f7", padx=8, pady=4)
        grid_frame.pack(fill="both", expand=True)

        cols = 16
        for octet in range(1, 256):
            r = (octet - 1) // cols
            c = (octet - 1) % cols
            btn = tk.Button(
                grid_frame,
                text=str(octet),
                width=4,
                height=1,
                relief="flat",
                bd=0,
                fg="#ffffff",
                bg=COLOR_UNKNOWN,
                activebackground="#3c4043",
                activeforeground="#ffffff",
                font=("Segoe UI", 9, "bold"),
                command=lambda o=octet: self._on_tile_click(o),
            )
            btn.grid(row=r, column=c, padx=2, pady=2, sticky="nsew")
            self.buttons[octet] = btn

        for c in range(cols):
            grid_frame.columnconfigure(c, weight=1)

    def refresh_subnets(self) -> None:
        subnets = detect_local_subnets()
        self.subnet_combo["values"] = subnets
        if self.subnet_var.get() not in subnets:
            self.subnet_var.set(subnets[0])
        self.status_var.set(f"Detected: {', '.join(subnets)}")

    def _parse_base_prefix(self) -> str:
        raw = self.subnet_var.get().strip()
        try:
            net = ipaddress.IPv4Network(raw, strict=False)
            parts = str(net.network_address).split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}"
        except ValueError:
            return "192.168.1"

    def _init_grid_for_subnet(self, cidr: str) -> None:
        prefix = self._parse_base_prefix()
        self.states.clear()
        for octet in range(1, 256):
            ip = f"{prefix}.{octet}"
            self.states[octet] = HostState(octet=octet, ip=ip)
            btn = self.buttons[octet]
            btn.configure(bg=COLOR_UNKNOWN, text=str(octet))
        self.status_var.set(f"{cidr or prefix + '.0/24'} | Ready (1-255)")

    def _on_subnet_change(self) -> None:
        self.stop_scan()
        self._init_grid_for_subnet(self.subnet_var.get().strip())

    def _on_tile_click(self, octet: int) -> None:
        self.selected_octet = octet
        st = self.states.get(octet)
        if not st:
            return
        cidr = self.subnet_var.get().strip() or "LAN"
        if st.status == "UP":
            detail = f"Connected ({st.rtt_ms:.1f} ms)" if st.rtt_ms is not None else "Connected"
        elif st.status == "DOWN":
            detail = f"No response (last seen {st.last_seen})"
        else:
            detail = "No response"
        self.status_var.set(f"{cidr} | Host .{octet} ({st.ip}) | {detail}")

    def start_scan(self) -> None:
        if self.worker_thread and self.worker_thread.is_alive():
            return
        self._init_grid_for_subnet(self.subnet_var.get().strip())
        self.stop_event.clear()
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")

        self.worker_thread = threading.Thread(target=self._scan_loop, daemon=True)
        self.worker_thread.start()

    def stop_scan(self) -> None:
        self.stop_event.set()
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _scan_loop(self) -> None:
        while not self.stop_event.is_set():
            cycle_start = time.monotonic()
            octets = list(range(1, 256))
            ips = {o: self.states[o].ip for o in octets}

            with ThreadPoolExecutor(max_workers=64) as pool:
                futures = {pool.submit(ping_ip, ips[o], 700): o for o in octets}
                for fut in as_completed(futures):
                    if self.stop_event.is_set():
                        break
                    octet = futures[fut]
                    is_up, rtt = fut.result()
                    now_str = datetime.now().strftime("%H:%M:%S")
                    self.root.after(0, self._apply_result, octet, is_up, rtt, now_str)

            if not self.monitor_var.get() or self.stop_event.is_set():
                break

            elapsed = time.monotonic() - cycle_start
            sleep_for = max(0.0, 15.0 - elapsed)
            while sleep_for > 0 and not self.stop_event.is_set():
                step = min(0.5, sleep_for)
                time.sleep(step)
                sleep_for -= step

        self.root.after(0, self._on_worker_done)

    def _apply_result(self, octet: int, is_up: bool, rtt: float | None, now_str: str) -> None:
        st = self.states[octet]
        st.rtt_ms = rtt
        if is_up:
            st.status = "UP"
            st.ever_up = True
            st.last_seen = now_str
            color = COLOR_UP
        else:
            st.status = "DOWN" if st.ever_up else "UNKNOWN"
            color = COLOR_DOWN if st.ever_up else COLOR_UNKNOWN

        self.buttons[octet].configure(bg=color)

        up_count = sum(1 for s in self.states.values() if s.status == "UP")
        down_count = sum(1 for s in self.states.values() if s.status == "DOWN")
        cidr = self.subnet_var.get().strip() or "LAN"
        if self.selected_octet == octet:
            self._on_tile_click(octet)
        else:
            self.status_var.set(
                f"{cidr} | UP: {up_count} | DOWN: {down_count} | Last: .{octet}"
            )

    def _on_worker_done(self) -> None:
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")


def main() -> None:
    root = tk.Tk()
    LanMonitorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()