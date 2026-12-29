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

COLOR_UNKNOWN = "#5f6368"       # Grey: no response yet
COLOR_UP = "#1e8e3e"            # Green: connected / responded
COLOR_DOWN = "#d93025"          # Red: was connected, now not connected
COLOR_MATCH_BG = "#b06000"      # Steady amber fill for matched cards during search
COLOR_FLASH_BG = "#ffe082"      # Bright pulse fill when a card first matches
COLOR_FLASH_FG = "#202124"      # Dark text during bright flash for contrast
COLOR_DIM_FG = "#cfd8dc"        # Muted text on non-matching cards during search

SEARCH_DEBOUNCE_MS = 80
ARP_CACHE_TTL_SEC = 5.0


@dataclass
class HostState:
    octet: int
    ip: str
    status: str = "UNKNOWN"  # UNKNOWN | UP | DOWN
    ever_up: bool = False
    rtt_ms: float | None = None
    last_seen: str | None = None
    hostname: str | None = None
    mac: str | None = None
    resolved_once: bool = False
    search_blob: str = ""
    last_visual: tuple[str, str] = ("", "")

    def rebuild_search_blob(self) -> None:
        host = (self.hostname or "").lower()
        mac = (self.mac or "").lower()
        mac_compact = re.sub(r"[^0-9a-f]", "", mac)
        self.search_blob = f"{self.ip}|{host}|{mac}|{mac_compact}"


class Tooltip:
    """Lightweight floating tooltip with cheap cursor moves."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.win: tk.Toplevel | None = None
        self.label: tk.Label | None = None
        self._last_text: str = ""
        self._width = 0
        self._height = 0

    def show(self, text: str, x: int, y: int) -> None:
        if self.win is None:
            self.win = tk.Toplevel(self.root)
            self.win.wm_overrideredirect(True)
            try:
                self.win.wm_attributes("-topmost", True)
            except tk.TclError:
                pass
            self.label = tk.Label(
                self.win,
                text=text,
                justify="left",
                background="#1f2328",
                foreground="#f0f6fc",
                relief="solid",
                borderwidth=1,
                padx=8,
                pady=6,
                font=("Consolas", 9),
            )
            self.label.pack()
            self._last_text = text
            self.win.update_idletasks()
            self._width = self.win.winfo_reqwidth()
            self._height = self.win.winfo_reqheight()
        elif text != self._last_text and self.label is not None:
            self.label.configure(text=text)
            self._last_text = text
            self.win.update_idletasks()
            self._width = self.win.winfo_reqwidth()
            self._height = self.win.winfo_reqheight()

        self.move(x, y)

    def move(self, x: int, y: int) -> None:
        if self.win is None:
            return
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        pos_x = min(x + 14, max(0, screen_w - self._width - 8))
        pos_y = min(y + 16, max(0, screen_h - self._height - 8))
        self.win.wm_geometry(f"+{pos_x}+{pos_y}")

    def hide(self) -> None:
        if self.win is not None:
            self.win.destroy()
            self.win = None
            self.label = None
            self._last_text = ""


class ArpCache:
    """Thread-safe TTL cache for local ARP table lookups."""

    def __init__(self, ttl_sec: float = ARP_CACHE_TTL_SEC) -> None:
        self.ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._data: dict[str, str] = {}
        self._updated_at = 0.0

    def get(self, force: bool = False) -> dict[str, str]:
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._updated_at) < self.ttl_sec and self._data:
                return self._data

        fresh = _read_arp_table()
        with self._lock:
            if fresh or not self._data:
                self._data = fresh
            self._updated_at = time.monotonic()
            return self._data


def _read_arp_table() -> dict[str, str]:
    arp_map: dict[str, str] = {}
    system = platform.system().lower()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if system == "windows" else 0

    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=2.0,
            creationflags=flags,
            check=False,
        )
    except OSError:
        return arp_map

    for line in proc.stdout.splitlines():
        m = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})",
            line,
        )
        if m:
            ip, mac = m.group(1), m.group(2).upper().replace("-", ":")
            if mac != "FF:FF:FF:FF:FF:FF":
                arp_map[ip] = mac
    return arp_map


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


def resolve_hostname(ip: str, timeout: float = 0.5) -> str | None:
    """Resolve PC/host name via reverse DNS using a short-lived socket."""
    try:
        addr_info = socket.getaddrinfo(ip, None)
        if not addr_info:
            return None
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.close()
        # Use a thread-safe per-call timeout via DNS/nameinfo where possible
        prev = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            return name
        finally:
            socket.setdefaulttimeout(prev)
    except OSError:
        return None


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
        self.root.resizable(False, False)

        self.stop_event = threading.Event()
        self.worker_thread: threading.Thread | None = None
        self.lookup_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="lookup")
        self.arp_cache = ArpCache()

        self.monitor_var = tk.BooleanVar(value=True)
        self.subnet_var = tk.StringVar()
        self.search_var = tk.StringVar()

        self.states: dict[int, HostState] = {}
        self.buttons: dict[int, tk.Button] = {}
        self.flash_jobs: dict[int, str] = {}
        self.flashing_octets: set[int] = set()
        self.matched_octets: set[int] = set()
        self.search_debounce_job: str | None = None
        self.active_query: str = ""

        self.up_count = 0
        self.down_count = 0
        self.selected_octet: int | None = None
        self.hovered_octet: int | None = None
        self.resolving_ips: set[str] = set()
        self.resolve_lock = threading.Lock()
        self.tooltip = Tooltip(root)

        self._build_ui()
        self.refresh_subnets()
        self._init_grid_for_subnet(self.subnet_var.get())
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _safe_after(self, delay_ms: int, callback: Any, *args: Any) -> None:
        if self.stop_event.is_set():
            return
        try:
            if not self.root.winfo_exists():
                return
            self.root.after(delay_ms, callback, *args)
        except (RuntimeError, tk.TclError):
            pass


    def _on_close(self) -> None:
        if getattr(self, "_closing", False):
            return
        self._closing = True
        self.stop_event.set()
        self.tooltip.hide()
        self.lookup_pool.shutdown(wait=False, cancel_futures=True)
        if self.worker_thread and self.worker_thread.is_alive():
            self.worker_thread.join(timeout=1.0)
        try:
            if self.root.winfo_exists():
                self.root.destroy()
        except tk.TclError:
            pass

    def _build_ui(self) -> None:
        top = tk.Frame(self.root, bg="#f4f5f7", padx=8, pady=8)
        top.pack(fill="x")

        self.subnet_combo = ttk.Combobox(top, textvariable=self.subnet_var, width=22)
        self.subnet_combo.pack(side="left", padx=(0, 6))
        self.subnet_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_subnet_change())
        self.subnet_combo.bind("<Return>", lambda _e: self._on_subnet_change())

        self.refresh_btn = ttk.Button(top, text="Refresh", command=self.refresh_subnets)
        self.refresh_btn.pack(side="left", padx=3)

        self.scan_btn = ttk.Button(top, text="Scan", command=self.start_scan)
        self.scan_btn.pack(side="left", padx=3)

        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=3)

        search_box = tk.Frame(top, bg="#f4f5f7")
        search_box.pack(side="right", fill="x", expand=True, padx=(12, 0))

        ttk.Label(search_box, text="Search:", background="#f4f5f7").pack(side="left", padx=(0, 4))
        self.search_entry = ttk.Entry(search_box, textvariable=self.search_var)
        self.search_entry.pack(side="left", fill="x", expand=True)
        self.search_var.trace_add("write", lambda *_: self._schedule_search_filter())

        self.clear_search_btn = ttk.Button(
            search_box, text="Clear", width=6, command=self._clear_search
        )
        self.clear_search_btn.pack(side="left", padx=(4, 0))

        controls = tk.Frame(self.root, bg="#f4f5f7", padx=8)
        controls.pack(fill="x")

        ttk.Checkbutton(controls, text="Monitor mode", variable=self.monitor_var).pack(side="left")
        ttk.Label(
            controls,
            text="   Select or type a /24 | 15 s cycle | 1–255 | Search PC name, MAC, or IP",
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
            btn.bind("<Enter>", lambda e, o=octet: self._on_tile_enter(e, o))
            btn.bind("<Motion>", lambda e, o=octet: self._on_tile_motion(e, o))
            btn.bind("<Leave>", lambda _e, o=octet: self._on_tile_leave(o))
            self.buttons[octet] = btn

        for c in range(cols):
            grid_frame.columnconfigure(c, weight=1)


        footer = tk.Label(
            self.root,
            text="Created by: Wil Fred",
            anchor="e",
            bg="#f4f5f7",
            fg="#5f6368",
            padx=10,
            font=("Segoe UI", 8),
        )
        footer.pack(fill="x", pady=(0, 6))

    @staticmethod
    def _status_color(st: HostState) -> str:
        if st.status == "UP":
            return COLOR_UP
        if st.status == "DOWN":
            return COLOR_DOWN
        return COLOR_UNKNOWN

    def _set_button_visual(self, octet: int, bg: str, fg: str) -> None:
        st = self.states.get(octet)
        btn = self.buttons.get(octet)
        if not st or not btn:
            return
        visual = (bg, fg)
        if st.last_visual != visual:
            st.last_visual = visual
            btn.configure(bg=bg, fg=fg)

    def _cancel_flash(self, octet: int) -> None:
        job_id = self.flash_jobs.pop(octet, None)
        if job_id is not None:
            try:
                self.root.after_cancel(job_id)
            except tk.TclError:
                pass
        self.flashing_octets.discard(octet)

    def _cancel_all_flashes(self) -> None:
        for job_id in self.flash_jobs.values():
            try:
                self.root.after_cancel(job_id)
            except tk.TclError:
                pass
        self.flash_jobs.clear()
        self.flashing_octets.clear()

    def _pulse_card(self, octet: int, step: int = 0) -> None:
        self.flash_jobs.pop(octet, None)
        st = self.states.get(octet)
        if not st:
            self.flashing_octets.discard(octet)
            return

        has_query = bool(self.active_query)
        is_match = has_query and (octet in self.matched_octets)
        if not is_match:
            self.flashing_octets.discard(octet)
            self._set_button_visual(
                octet, self._status_color(st), COLOR_DIM_FG if has_query else "#ffffff"
            )
            return

        if step in (0, 2):
            self.flashing_octets.add(octet)
            self._set_button_visual(octet, COLOR_FLASH_BG, COLOR_FLASH_FG)
            self.flash_jobs[octet] = self.root.after(
                140, lambda o=octet, s=step + 1: self._pulse_card(o, s)
            )
        elif step == 1:
            self._set_button_visual(octet, COLOR_MATCH_BG, "#ffffff")
            self.flash_jobs[octet] = self.root.after(
                140, lambda o=octet, s=step + 1: self._pulse_card(o, s)
            )
        else:
            self.flashing_octets.discard(octet)
            self._set_button_visual(octet, COLOR_MATCH_BG, "#ffffff")

    def _clear_search(self) -> None:
        self.search_var.set("")
        self.search_entry.focus_set()
        self._apply_search_filter()

    def _schedule_search_filter(self) -> None:
        if self.search_debounce_job is not None:
            try:
                self.root.after_cancel(self.search_debounce_job)
            except tk.TclError:
                pass
        self.search_debounce_job = self.root.after(SEARCH_DEBOUNCE_MS, self._apply_search_filter)

    @staticmethod
    def _build_query_tokens(raw_query: str) -> tuple[str, str]:
        q = raw_query.strip().lower()
        q_mac = re.sub(r"[^0-9a-f]", "", q)
        return q, q_mac

    def _matches_tokens(self, st: HostState, q: str, q_mac: str) -> bool:
        if not q:
            return False
        if q in st.search_blob:
            return True
        if len(q_mac) >= 2 and q_mac in st.search_blob:
            return True
        return False

    def _apply_search_filter(self) -> None:
        self.search_debounce_job = None
        q, q_mac = self._build_query_tokens(self.search_var.get())
        self.active_query = q
        has_query = bool(q)
        previous_matches = self.matched_octets
        matched: set[int] = set()

        for octet, st in self.states.items():
            is_match = self._matches_tokens(st, q, q_mac) if has_query else False
            if is_match:
                matched.add(octet)

            if not has_query:
                self._cancel_flash(octet)
                self._set_button_visual(octet, self._status_color(st), "#ffffff")
            elif is_match:
                if octet not in previous_matches:
                    self._cancel_flash(octet)
                    self._pulse_card(octet, 0)
                elif octet not in self.flashing_octets:
                    self._set_button_visual(octet, COLOR_MATCH_BG, "#ffffff")
            else:
                self._cancel_flash(octet)
                self._set_button_visual(octet, self._status_color(st), COLOR_DIM_FG)

        self.matched_octets = matched
        self._update_status_bar(last_octet=None)

    def _update_status_bar(self, last_octet: int | None) -> None:
        cidr = self.subnet_var.get().strip() or "LAN"
        if self.active_query:
            count = len(self.matched_octets)
            if count:
                sample = ", ".join(f".{o}" for o in sorted(self.matched_octets)[:8])
                suffix = f" ({sample}{'...' if count > 8 else ''})"
            else:
                suffix = ""
            self.status_var.set(f"{cidr} | Search '{self.active_query}': {count} match(es){suffix}")
            return

        if self.selected_octet is not None and last_octet == self.selected_octet:
            self._on_tile_click(self.selected_octet)
            return

        tail = f" | Last: .{last_octet}" if last_octet is not None else ""
        self.status_var.set(
            f"{cidr} | UP: {self.up_count} | DOWN: {self.down_count}{tail}"
        )

    def _format_details(self, st: HostState) -> str:
        pc_name = st.hostname or ("Resolving..." if not st.resolved_once else "Unknown / Unresolved")
        mac_addr = st.mac or "Not in ARP"
        if st.status == "UP":
            status_text = "Connected (UP)"
            rtt_text = f"{st.rtt_ms:.1f} ms" if st.rtt_ms is not None else "n/a"
        elif st.status == "DOWN":
            status_text = "Disconnected (DOWN)"
            rtt_text = "timeout"
        else:
            status_text = "Unknown / No response"
            rtt_text = "-"

        last_seen = st.last_seen or "Never"
        return (
            f"PC Name : {pc_name}\n"
            f"IP      : {st.ip}\n"
            f"MAC     : {mac_addr}\n"
            f"Status  : {status_text}\n"
            f"RTT     : {rtt_text}\n"
            f"Last UP : {last_seen}"
        )

    def _on_tile_enter(self, event: tk.Event, octet: int) -> None:
        self.hovered_octet = octet
        st = self.states.get(octet)
        if not st:
            return
        self.tooltip.show(self._format_details(st), event.x_root, event.y_root)
        self._schedule_detail_lookup(st)

    def _on_tile_motion(self, event: tk.Event, octet: int) -> None:
        if self.hovered_octet != octet:
            self.hovered_octet = octet
        self.tooltip.move(event.x_root, event.y_root)

    def _on_tile_leave(self, octet: int) -> None:
        if self.hovered_octet == octet:
            self.hovered_octet = None
        self.tooltip.hide()

    def _schedule_detail_lookup(self, st: HostState) -> None:
        if st.resolved_once:
            return
        with self.resolve_lock:
            if st.ip in self.resolving_ips:
                return
            self.resolving_ips.add(st.ip)

        octet = st.octet
        ip = st.ip

        def worker() -> None:
            arp_map = self.arp_cache.get()
            mac = arp_map.get(ip)
            hostname = resolve_hostname(ip)
            if not self.stop_event.is_set():
                self._safe_after(0, self._apply_details, octet, ip, hostname, mac)

        self.lookup_pool.submit(worker)

    def _apply_details(
        self, octet: int, ip: str, hostname: str | None, mac: str | None
    ) -> None:
        with self.resolve_lock:
            self.resolving_ips.discard(ip)

        st = self.states.get(octet)
        if not st or st.ip != ip:
            return

        changed = False
        if hostname and hostname != st.hostname:
            st.hostname = hostname
            changed = True
        if mac and mac != st.mac:
            st.mac = mac
            changed = True
        st.resolved_once = True

        if changed:
            st.rebuild_search_blob()
            if self.active_query:
                self._schedule_search_filter()

        if self.hovered_octet == octet and self.tooltip.win is not None:
            self.tooltip.show(
                self._format_details(st),
                self.root.winfo_pointerx(),
                self.root.winfo_pointery(),
            )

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
        self.tooltip.hide()
        self._cancel_all_flashes()
        self.matched_octets.clear()
        self.up_count = 0
        self.down_count = 0

        prefix = self._parse_base_prefix()
        self.states.clear()
        for octet in range(1, 256):
            ip = f"{prefix}.{octet}"
            st = HostState(octet=octet, ip=ip)
            st.rebuild_search_blob()
            self.states[octet] = st
            btn = self.buttons[octet]
            st.last_visual = (COLOR_UNKNOWN, "#ffffff")
            btn.configure(bg=COLOR_UNKNOWN, fg="#ffffff", text=str(octet))

        if self.active_query:
            self._apply_search_filter()
        else:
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
        pc = f" | PC: {st.hostname}" if st.hostname else ""
        mac = f" | MAC: {st.mac}" if st.mac else ""
        if st.status == "UP":
            detail = f"Connected ({st.rtt_ms:.1f} ms)" if st.rtt_ms is not None else "Connected"
        elif st.status == "DOWN":
            detail = f"No response (last seen {st.last_seen})"
        else:
            detail = "No response"
        self.status_var.set(f"{cidr} | Host .{octet} ({st.ip}){pc}{mac} | {detail}")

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

    def _probe_host(self, ip: str, arp_map: dict[str, str]) -> tuple[bool, float | None, str | None]:
        is_up, rtt = ping_ip(ip, 700)
        mac = arp_map.get(ip)
        return is_up, rtt, mac

    def _scan_loop(self) -> None:
        while not self.stop_event.is_set():
            cycle_start = time.monotonic()
            octets = list(range(1, 256))
            ips = {o: self.states[o].ip for o in octets}
            arp_map = self.arp_cache.get(force=True)

            with ThreadPoolExecutor(max_workers=64) as pool:
                futures = {pool.submit(self._probe_host, ips[o], arp_map): o for o in octets}
                for fut in as_completed(futures):
                    if self.stop_event.is_set():
                        break
                    octet = futures[fut]
                    is_up, rtt, mac = fut.result()
                    now_str = datetime.now().strftime("%H:%M:%S")
                    self._safe_after(0, self._apply_result, octet, is_up, rtt, now_str, mac)

            if not self.monitor_var.get() or self.stop_event.is_set():
                break

            elapsed = time.monotonic() - cycle_start
            sleep_for = max(0.0, 15.0 - elapsed)
            while sleep_for > 0 and not self.stop_event.is_set():
                step = min(0.5, sleep_for)
                time.sleep(step)
                sleep_for -= step

        self._safe_after(0, self._on_worker_done)

    def _apply_result(
        self,
        octet: int,
        is_up: bool,
        rtt: float | None,
        now_str: str,
        mac: str | None = None,
    ) -> None:
        st = self.states.get(octet)
        if not st:
            return

        prev_status = st.status
        st.rtt_ms = rtt

        meta_changed = False
        if mac and mac != st.mac:
            st.mac = mac
            meta_changed = True

        if is_up:
            st.status = "UP"
            st.ever_up = True
            st.last_seen = now_str
        else:
            st.status = "DOWN" if st.ever_up else "UNKNOWN"

        if prev_status != st.status:
            if prev_status == "UP":
                self.up_count -= 1
            elif prev_status == "DOWN":
                self.down_count -= 1
            if st.status == "UP":
                self.up_count += 1
            elif st.status == "DOWN":
                self.down_count += 1

        if meta_changed:
            st.rebuild_search_blob()

        # Resolve hostnames lazily on the bounded lookup pool only for newly UP hosts
        if is_up and not st.resolved_once:
            self._schedule_detail_lookup(st)

        has_query = bool(self.active_query)
        q, q_mac = self._build_query_tokens(self.active_query)
        is_match = has_query and self._matches_tokens(st, q, q_mac)

        if is_match:
            was_match = octet in self.matched_octets
            self.matched_octets.add(octet)
            if not was_match and octet not in self.flashing_octets:
                self._pulse_card(octet, 0)
            elif octet not in self.flashing_octets:
                self._set_button_visual(octet, COLOR_MATCH_BG, "#ffffff")
        else:
            self.matched_octets.discard(octet)
            if octet not in self.flashing_octets:
                self._set_button_visual(
                    octet,
                    self._status_color(st),
                    COLOR_DIM_FG if has_query else "#ffffff",
                )

        self._update_status_bar(last_octet=octet)

        if self.hovered_octet == octet and self.tooltip.win is not None:
            self.tooltip.show(
                self._format_details(st),
                self.root.winfo_pointerx(),
                self.root.winfo_pointery(),
            )

    def _on_worker_done(self) -> None:
        try:
            if not self.root.winfo_exists():
                return
            self.scan_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
        except tk.TclError:
            pass


def main() -> None:
    root = tk.Tk()
    LanMonitorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()