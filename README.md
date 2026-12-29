
# LAN Monitor GUI (`lanmonitor.py`)

A standalone Python Tkinter desktop application that detects the connected device's active IPv4 `/24` subnet(s) and continuously monitors hosts `.1` through `.255` using concurrent ICMP `ping` checks.

![LAN Monitor GUI](https://github.com/Wilfred1097/lan-monitor/blob/main/GUI.PNG?raw=true)

## Purpose

`lanmonitor.py` provides a quick, zero-dependency visual map of a local `/24` network so you can see which IP addresses respond, inspect host details on hover, search devices in real time, and immediately spot hosts that drop offline after previously being reachable.

## Features

- **Automatic Subnet Detection:** Parses Windows `ipconfig` output (with a UDP-socket `/24` fallback) to populate the subnet selector while skipping loopback (`127.x.x.x`) and APIPA (`169.254.x.x`) addresses.
- **Subnet Selection & Controls:** Lets you choose a detected subnet or type a `/24` CIDR manually, with **Refresh**, **Scan**, and **Stop** buttons.
- **1–255 Tile Grid:** Displays hosts `.1`–`.255` in a 16-column grid; clicking any tile shows its IP, PC name, MAC (when cached), status, RTT (`ms`), or last-seen timestamp in the status bar.
- **Hover Details & Caching:** Floating tooltip displays PC/host name (reverse DNS), IP, MAC address (from a TTL-cached `arp -a` lookup), status, RTT, and last-seen time without blocking the UI.
- **Debounced Real-Time Search & Flash Highlighting:** Searches PC names, MAC addresses (format-insensitive), and IPs with an 80 ms debounce, flashing matched cards with a background pulse without shifting grid borders or resizing tiles.
- **Status Color Coding:** Uses grey (`#5f6368`) for unknown/no response yet, green (`#1e8e3e`) for connected/responded (`COLOR_UP`), red (`#d93025`) for hosts that were previously up (`ever_up`) and are now down, and amber (`#b06000` / `#ffe082` flash) for search matches.
- **Monitor Mode:** Repeats scans on a 15-second cycle when checked, or finishes after a single pass when unchecked.
- **Background Threading & Safe Teardown:** Runs up to 64 concurrent `ping` workers with `CREATE_NO_WINDOW` on Windows, a bounded lookup executor, incremental status counts, and teardown guards (`_safe_after`, closing flag, `WM_DELETE_WINDOW` handler) to avoid `TclError` and `RuntimeError` on exit.
- **Credits:** Displays `Created by: Wil Fred` in the UI.

## How It Works

1. **Discovery (`detect_local_subnets`):** Collects active IPv4 subnets on startup or when **Refresh** is clicked and loads them into the combobox.
2. **Grid Setup (`_init_grid_for_subnet`):** Extracts the first three octets of the selected CIDR, initializes `HostState` records for `1`–`255` (including precomputed `search_blob` values), and resets all tiles to grey.
3. **Probing (`_scan_loop` & `ping_ip`):** A daemon worker thread refreshes the TTL-cached ARP table and executes OS `ping` commands across a `ThreadPoolExecutor`, using platform-specific timeout flags (`-n 1 -w` on Windows, `-c 1 -W` on macOS/Linux) and parsing RTT from stdout.
4. **UI Synchronization (`_apply_result` & `_safe_after`):** Marshals probe results and lazy hostname/MAC lookups to the Tkinter main thread via guarded `after()` calls to update `ever_up`, `last_seen`, cached `UP`/`DOWN` counters, hover tooltips, and incremental tile visuals.
5. **Pacing & Cancellation:** In **Monitor mode**, waits in short intervals until 15 seconds have elapsed since the cycle started, exiting early if `stop_event` is triggered by **Stop**, a subnet change, or window teardown.

## Usage

```bat
cd C:\xampp\htdocs\lan-monitor
python lanmonitor.py