#!/usr/bin/env python3
"""
Umingle Peer Observer v6 — Dashboard-style OathNet Breach & Stealer viewer.
Unwraps items/meta envelopes, shows all fields, matches OathNet UI layout.
"""

import os, sys, time, argparse, threading, queue
from datetime import datetime

try:
    from scapy.all import sniff, IP, UDP, TCP
    import requests
    import tkinter as tk
    from tkinter import ttk
    import tkintermapview
except ImportError as e:
    print(f"[!] Missing dependency: {e}")
    sys.exit(1)

STUN_MAGIC = b'\x21\x12\xa4\x42'
STUN_XOR_MAPPED = 0x0020
GEO_API = "https://ipwho.is/{}"
OATHNET_BASE = "https://oathnet.org/api"
OATHNET_KEY = os.environ.get("OATHNET_API_KEY", "")

KNOWN_HOSTS = ["hetzner", "digitalocean", "ovh", "amazon", "aws",
               "contabo", "m247", "leaseweb", "choopa", "vultr"]
SKIP_ISPS = [
    "cloudflare", "twilio", "vonage", "nexmo", "azure",
    "microsoft corporation", "google llc", "google cloud", "akamai",
    "fastly", "cloudfront", "amazon.com", "digitalocean", "linode",
    "hetzner", "ovh", "contabo", "m247", "leaseweb", "choopa", "vultr",
    "oracle cloud", "alibaba", "tencent",
]

ui_q = queue.Queue()
seen_ips = set()
seen_lock = threading.Lock()
own_ip = None
stop_event = threading.Event()
counters = {"udp": 0, "tcp": 0, "stun": 0, "xor": 0, "skipped": 0}
oath_cache = {}

BG = "#0f0f14"
CARD_BG = "#171720"
CARD_BORDER = "#262636"
ACCENT = "#9fe"
YELLOW = "#ffd166"
CYAN = "#72efdd"
PINK = "#ff6b9d"
RED = "#ff4d6d"
GREEN = "#52b788"
MUTED = "#8b8ba3"
TEXT = "#e8e8f0"


def get_own_ip():
    global own_ip
    try:
        r = requests.get("https://ipwho.is/", timeout=5)
        d = r.json()
        if d.get("success", True):
            own_ip = d.get("ip")
    except Exception:
        pass


def parse_xor(payload):
    if len(payload) < 20 or payload[4:8] != STUN_MAGIC:
        return None
    off = 20
    while off + 4 <= len(payload):
        at = int.from_bytes(payload[off:off+2], 'big')
        al = int.from_bytes(payload[off+2:off+4], 'big')
        off += 4
        if off + al > len(payload):
            break
        if at == STUN_XOR_MAPPED and al >= 8 and payload[off+1] == 0x01:
            port = int.from_bytes(payload[off+2:off+4], 'big') ^ 0x2112
            ib = bytes([payload[off+4+i] ^ STUN_MAGIC[i] for i in range(4)])
            return ".".join(str(b) for b in ib), port
        off += al
        if al % 4:
            off += 4 - (al % 4)
    return None


def is_private(ip):
    if ip.startswith(("10.", "192.168.", "127.", "169.254.", "0.")):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except Exception:
            return False
    return False


def is_skippable_isp(isp):
    if not isp:
        return False
    low = isp.lower()
    return any(s in low for s in SKIP_ISPS)


def enrich(ip, port, verbose=False):
    if ip == own_ip or is_private(ip):
        return
    with seen_lock:
        if ip in seen_ips:
            return
        seen_ips.add(ip)
    if verbose:
        print(f"[peer] {ip}:{port}", flush=True)

    geo = {"city": "?", "region": "?", "country": "?", "isp": "?",
           "asn": "", "lat": None, "lon": None, "failed": False}
    try:
        r = requests.get(GEO_API.format(ip), timeout=4)
        d = r.json()
        if d.get("success", True):
            c = d.get("connection") or {}
            geo.update({
                "city": d.get("city", "?"),
                "region": d.get("region_code", "?"),
                "country": d.get("country_code", "?"),
                "isp": c.get("isp") or c.get("org") or "?",
                "asn": str(c.get("asn", "")),
                "lat": d.get("latitude"),
                "lon": d.get("longitude"),
            })
        else:
            geo["failed"] = True
    except Exception:
        geo["failed"] = True

    if not geo["failed"] and is_skippable_isp(geo["isp"]):
        counters["skipped"] += 1
        return
    ui_q.put(("peer", ip, port, geo))


def packet_cb(pkt):
    if IP not in pkt:
        return
    if UDP in pkt:
        counters["udp"] += 1
        payload = bytes(pkt[UDP].payload)
    elif TCP in pkt:
        counters["tcp"] += 1
        payload = bytes(pkt[TCP].payload)
    else:
        return
    if len(payload) < 20 or payload[4:8] != STUN_MAGIC:
        return
    counters["stun"] += 1
    res = parse_xor(payload)
    if res:
        counters["xor"] += 1
        ip, port = res
        threading.Thread(target=enrich, args=(ip, port, VERBOSE), daemon=True).start()


def sniffer(iface):
    try:
        sniff(iface=iface, prn=packet_cb, store=False,
              stop_filter=lambda _: stop_event.is_set())
    except Exception as e:
        ui_q.put(("error", repr(e)))


# ---------------- OathNet ----------------
def oathnet_search(kind, query):
    if not OATHNET_KEY:
        return False, "OATHNET_API_KEY not set in environment"
    url = f"{OATHNET_BASE}/service/v2/{kind}/search"
    try:
        r = requests.get(url, params={"q": query},
                         headers={"x-api-key": OATHNET_KEY}, timeout=15)
        if r.status_code == 401:
            return False, "401 Unauthorized (check API key)"
        if r.status_code == 429:
            return False, "429 rate-limited by OathNet"
        r.raise_for_status()
        payload = r.json()
        if not payload.get("success", True):
            return False, payload.get("message", payload.get("error", "unknown OathNet error"))
        return True, unwrap_items(payload)
    except Exception as e:
        return False, f"request failed: {e}"


def unwrap_items(payload):
    """Unwrap paginated {success, data: {items:[], meta:{}}} or flat list."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    data = payload.get("data", payload)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("items", "results", "records", "logs", "entries"):
            v = data.get(k)
            if isinstance(v, list):
                return v
        # sometimes nested one more level
        for v in data.values():
            if isinstance(v, dict):
                for k in ("items", "results", "records", "logs"):
                    if isinstance(v.get(k), list):
                        return v[k]
    return []


def fmt_val(v):
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, (dict, list)):
        return str(v)
    return str(v)


def country_cc(rec):
    for k in ("country_code", "cc", "countryCode", "country"):
        v = rec.get(k)
        if isinstance(v, str) and len(v) == 2:
            return v.upper()
        if isinstance(v, str) and v:
            return v[:2].upper()
    return ""


def pick_first(d, keys, default=""):
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}):
            return v
    return default


def extract_identity(rec):
    """Pull identity/credential rows for a record."""
    lines = []
    email = pick_first(rec, ("email", "mail", "email_address"))
    user = pick_first(rec, ("username", "user", "login", "username_login"))
    phone = pick_first(rec, ("phone", "phone_number", "phone_mobile"))
    pwd = pick_first(rec, ("password", "pass", "pwd", "password_plain"))
    full = pick_first(rec, ("full_name", "name", "first_name"))
    if email:
        lines.append(("Email", email))
    if user:
        lines.append(("Username", user))
    if phone:
        lines.append(("Phone", phone))
    if pwd:
        lines.append(("Password", pwd))
    if full:
        lines.append(("Name", full))
    return lines


# ---------------- UI ----------------
class App:
    def __init__(self, root, iface):
        self.root = root
        self.iface = iface
        self.n = 0
        self.t0 = time.time()

        root.title("Umingle Peer Observer")
        root.geometry("1440x860")
        root.configure(bg=BG)

        wrap = tk.Frame(root, bg=BG)
        wrap.pack(fill="both", expand=True, padx=6, pady=6)

        left = tk.Frame(wrap, bg=BG)
        left.pack(side="left", fill="both", expand=True)

        right = tk.Frame(wrap, bg=BG, width=560)
        right.pack(side="right", fill="both", expand=True)

        head = tk.Frame(left, bg=BG)
        head.pack(fill="x", pady=(0, 6))
        tk.Label(head, text="Umingle Peer Observer", fg=ACCENT, bg=BG,
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        self.status = tk.Label(head, text="starting…", fg=MUTED, bg=BG,
                               font=("Segoe UI", 9))
        self.status.pack(side="right")

        cols = ("#", "ip", "port", "city", "region", "cc", "isp", "asn", "oath")
        st = ttk.Style()
        st.theme_use("clam")
        st.configure("Treeview", background="#15151e", fieldbackground="#15151e",
                     foreground=TEXT, rowheight=24, borderwidth=0)
        st.configure("Treeview.Heading", background="#1d1d2b", foreground=ACCENT, borderwidth=0)
        st.map("Treeview", background=[("selected", "#26355c")])
        widths = {"#": 35, "ip": 130, "port": 60, "city": 110, "region": 60,
                  "cc": 40, "isp": 180, "asn": 80, "oath": 90}
        self.tree = ttk.Treeview(left, columns=cols, show="headings", height=22)
        for c in cols:
            self.tree.heading(c, text=c)
            self.tree.column(c, width=widths[c], anchor="w")
        self.tree.pack(fill="both", expand=True)
        for tag, color in [("peer", GREEN), ("vpn", PINK), ("fail", MUTED)]:
            self.tree.tag_configure(tag, foreground=color)
        self.tree.bind("<Double-1>", self.on_row_double)
        self.tree.bind("<Button-3>", self.on_row_right_click)

        foot = tk.Frame(left, bg=BG)
        foot.pack(fill="x", pady=(6, 0))
        self.counts = tk.Label(foot, text="peers: 0", fg=MUTED, bg=BG,
                               font=("Segoe UI", 9))
        self.counts.pack(side="left")
        self.own = tk.Label(foot, text="own IP: …", fg=MUTED, bg=BG,
                            font=("Segoe UI", 9))
        self.own.pack(side="right")

        try:
            self.map = tkintermapview.TkinterMapView(right, corner_radius=0)
            self.map.pack(fill="both", expand=True)
            self.map.set_position(20, 0)
            self.map.set_zoom(2)
        except Exception as e:
            self.map = None
            tk.Label(right, text=f"Map unavailable:\n{e}", fg=RED, bg=BG).pack()

        # OathNet window
        self.oath_win = tk.Toplevel(root)
        self.oath_win.withdraw()
        self.oath_win.title("OathNet — Breach + Stealer")
        self.oath_win.geometry("1360x820")
        self.oath_win.configure(bg=BG)
        self.oath_win.protocol("WM_DELETE_WINDOW", self.oath_win.withdraw)

        top = tk.Frame(self.oath_win, bg=BG)
        top.pack(fill="x", padx=10, pady=8)
        self.oath_header = tk.Label(top, text="", fg=ACCENT, bg=BG,
                                    font=("Segoe UI", 12, "bold"))
        self.oath_header.pack(side="left")
        self.oath_summary = tk.Label(top, text="", fg=MUTED, bg=BG,
                                     font=("Segoe UI", 9))
        self.oath_summary.pack(side="right")

        paned = tk.PanedWindow(self.oath_win, orient="horizontal",
                               sashwidth=6, bg=BG, bd=0)
        paned.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.breach_frame = self._make_side(paned, "Security Breaches", YELLOW)
        self.stealer_frame = self._make_side(paned, "Stolen Information", CYAN)

        threading.Thread(target=get_own_ip, daemon=True).start()
        threading.Thread(target=sniffer, args=(iface,), daemon=True).start()
        root.after(150, self.pump)
        root.after(500, self.tick_status)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _make_side(self, paned, title, color):
        frame = tk.Frame(paned, bg=BG)
        paned.add(frame, stretch="always")

        hdr = tk.Frame(frame, bg=BG)
        hdr.pack(fill="x", padx=4, pady=(2, 4))
        tk.Label(hdr, text=title, fg=color, bg=BG,
                 font=("Segoe UI", 11, "bold")).pack(side="left")

        canvas = tk.Canvas(frame, bg=BG, highlightthickness=0)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        inner = tk.Frame(canvas, bg=BG)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win, width=e.width))

        frame._inner = inner
        frame._canvas = canvas
        frame._scroll = scroll
        return frame

    def _clear_side(self, frame):
        for w in frame._inner.winfo_children():
            w.destroy()

    def _populate_side(self, frame, ok, data, kind, ip):
        inner = frame._inner
        if not ok:
            tk.Label(inner, text=f"[!] {data}", fg=RED, bg=BG,
                     font=("Consolas", 9), wraplength=560, justify="left").pack(
                anchor="w", padx=6, pady=6)
            return
        if not data:
            tk.Label(inner, text=f"No {kind} records found for {ip}", fg=MUTED,
                     bg=BG, font=("Consolas", 9)).pack(anchor="w", padx=6, pady=6)
            return

        tk.Label(inner, text=f"{len(data)} {kind} result(s) for {ip}",
                 fg=ACCENT, bg=BG, font=("Consolas", 9, "bold")).pack(
            anchor="w", padx=6, pady=(4, 4))

        for i, rec in enumerate(data, 1):
            if not isinstance(rec, dict):
                rec = {"value": rec}
            self._render_record_card(inner, i, rec, kind, ip)

    def _render_record_card(self, parent, idx, rec, kind, ip):
        card = tk.Frame(parent, bg=CARD_BG, highlightbackground=CARD_BORDER,
                        highlightthickness=1)
        card.pack(fill="x", padx=4, pady=4)

        # Card header bar
        hdr = tk.Frame(card, bg=CARD_BG)
        hdr.pack(fill="x", padx=8, pady=(6, 4))

        badge_text = "BREACH" if kind == "breach" else "INFECTED DEVICE"
        badge_fg = RED if kind == "breach" else YELLOW
        tk.Label(hdr, text=f" #{idx} {badge_text} ", fg="#111", bg=badge_fg,
                 font=("Segoe UI", 8, "bold")).pack(side="left")

        cc = country_cc(rec)
        date = pick_first(rec, ("captured_at", "date", "breach_date", "created_at", "timestamp", "added"))
        if cc or date:
            meta = "  ".join(x for x in [
                f"Country: {cc}" if cc else "",
                f"Captured: {date}" if date else "",
            ] if x)
            tk.Label(hdr, text=meta, fg=MUTED, bg=CARD_BG,
                     font=("Segoe UI", 8)).pack(side="right")

        # Top identity / credential block
        id_lines = extract_identity(rec)
        # Also pull from nested credentials/victims arrays if present
        creds = pick_first(rec, ("credentials", "logins", "accounts", "hits", "victims"))
        if isinstance(creds, list) and creds:
            id_lines.append(("Credentials", f"{len(creds)} entries"))
        if isinstance(creds, list):
            for ci, c in enumerate(creds[:10]):
                if isinstance(c, dict):
                    u = pick_first(c, ("username", "user", "login", "email"))
                    p = pick_first(c, ("password", "pass", "pwd"))
                    if u or p:
                        id_lines.append((f"Cred #{ci+1}", f"{u} : {p}"))

        if id_lines:
            grid = tk.Frame(card, bg=CARD_BG)
            grid.pack(fill="x", padx=10, pady=4)
            for r_i, (k, v) in enumerate(id_lines):
                tk.Label(grid, text=f"{k}:", fg=MUTED, bg=CARD_BG,
                         font=("Consolas", 9), anchor="nw", width=16,
                         justify="left").grid(row=r_i, column=0, sticky="nw", pady=1)
                tk.Label(grid, text=str(v), fg=TEXT, bg=CARD_BG,
                         font=("Consolas", 9), anchor="nw",
                         justify="left", wraplength=480).grid(
                    row=r_i, column=1, sticky="nw", pady=1)

        # Victims / owner / device section (for stealer logs)
        victims = pick_first(rec, ("victims",))
        if isinstance(victims, list) and victims:
            self._section(card, "Victim / Owner")
            for vi, vic in enumerate(victims):
                if not isinstance(vic, dict):
                    continue
                box = tk.Frame(card, bg="#1d1d2b", highlightbackground=CARD_BORDER,
                               highlightthickness=1)
                box.pack(fill="x", padx=8, pady=3)
                os_info = pick_first(vic, ("os", "os_info", "platform", "system"))
                dev_name = pick_first(vic, ("computer_name", "device_name", "hostname", "hwid"))
                if dev_name or os_info:
                    tk.Label(box, text=f"Device: {dev_name}  |  OS: {os_info}",
                             fg=TEXT, bg="#1d1d2b", font=("Consolas", 9, "bold"),
                             anchor="w").pack(fill="x", padx=6, pady=(4, 2))
                # profiles
                profs = pick_first(vic, ("linked_profiles", "profiles", "social", "accounts"))
                if isinstance(profs, list) and profs:
                    tk.Label(box, text="Linked Profiles:", fg=MUTED, bg="#1d1d2b",
                             font=("Segoe UI", 8)).pack(anchor="w", padx=6, pady=(2, 0))
                    for pr in profs[:10]:
                        if isinstance(pr, dict):
                            pn = pick_first(pr, ("name", "platform", "username", "service"))
                            pu = pick_first(pr, ("username", "url", "handle", "id"))
                            tk.Label(box, text=f"  • {pn}: {pu}", fg=CYAN, bg="#1d1d2b",
                                     font=("Consolas", 9), anchor="w").pack(
                                fill="x", padx=10, pady=1)
                # contacts / emails / phones
                contacts = pick_first(vic, ("contacts", "emails", "phones"))
                if isinstance(contacts, dict):
                    for ck, cv in contacts.items():
                        if isinstance(cv, list):
                            for item in cv[:10]:
                                tk.Label(box, text=f"  {ck}: {item}", fg=TEXT, bg="#1d1d2b",
                                         font=("Consolas", 9), anchor="w").pack(
                                    fill="x", padx=10, pady=1)
                elif isinstance(contacts, list):
                    for item in contacts[:10]:
                        tk.Label(box, text=f"  Contact: {item}", fg=TEXT, bg="#1d1d2b",
                                 font=("Consolas", 9), anchor="w").pack(
                            fill="x", padx=10, pady=1)

        # Structured Breach fields (full_name, phone, ip, city, lat, etc.)
        breach_fields = ("full_name", "phone", "phone_mobile", "phone_national",
                         "email", "ip", "city", "region", "country", "zip",
                         "lat", "lon", "dob", "gender", "database", "db",
                         "source", "password", "username")
        shown = set(k.lower() for k, _ in id_lines)
        extra = []
        for k in breach_fields:
            if k in rec and k.lower() not in shown and rec[k] not in (None, ""):
                extra.append((k, rec[k]))
                shown.add(k.lower())
        if extra:
            self._section(card, "Details")
            grid2 = tk.Frame(card, bg=CARD_BG)
            grid2.pack(fill="x", padx=10, pady=4)
            for ri, (k, v) in enumerate(extra):
                tk.Label(grid2, text=f"{k}:", fg=MUTED, bg=CARD_BG,
                         font=("Consolas", 9), anchor="nw", width=16).grid(
                    row=ri, column=0, sticky="nw", pady=1)
                tk.Label(grid2, text=fmt_val(v), fg=TEXT, bg=CARD_BG,
                         font=("Consolas", 9), anchor="nw", wraplength=480).grid(
                    row=ri, column=1, sticky="nw", pady=1)

        # Remaining unknown top-level keys (excluding known wrappers/nested)
        skip_keys = {"items", "meta", "victims", "credentials", "logins",
                     "accounts", "hits", "contacts", "linked_profiles"} | shown | set(breach_fields)
        rest = []
        for k, v in rec.items():
            if k.lower() in skip_keys or v in (None, "", [], {}):
                continue
            if isinstance(v, (dict, list)):
                # render nested depth-1 if useful
                if isinstance(v, dict) and len(v) <= 12:
                    for nk, nv in v.items():
                        if not isinstance(nv, (dict, list)):
                            rest.append((f"{k}.{nk}", nv))
                continue
            rest.append((k, v))
        if rest:
            self._section(card, "Other Fields")
            grid3 = tk.Frame(card, bg=CARD_BG)
            grid3.pack(fill="x", padx=10, pady=4)
            for ri, (k, v) in enumerate(rest[:40]):
                tk.Label(grid3, text=f"{k}:", fg=MUTED, bg=CARD_BG,
                         font=("Consolas", 9), anchor="nw", width=18).grid(
                    row=ri, column=0, sticky="nw", pady=1)
                tk.Label(grid3, text=fmt_val(v), fg=TEXT, bg=CARD_BG,
                         font=("Consolas", 9), anchor="nw", wraplength=460).grid(
                    row=ri, column=1, sticky="nw", pady=1)

        tk.Frame(card, bg=CARD_BORDER, height=1).pack(fill="x", padx=8, pady=(4, 6))

    def _section(self, parent, title):
        tk.Label(parent, text=f"── {title} ──", fg=ACCENT, bg=CARD_BG,
                 font=("Segoe UI", 9, "bold"), anchor="w").pack(
            fill="x", padx=8, pady=(4, 2))

    def tick_status(self):
        elapsed = max(1e-3, time.time() - self.t0)
        key_state = "key✓" if OATHNET_KEY else "key✗"
        self.status.config(
            text=f"iface={self.iface or 'all'}  udp={counters['udp']}  "
                 f"stun={counters['stun']}  xor={counters['xor']}  "
                 f"skipped={counters['skipped']}  {key_state}  "
                 f"({counters['udp']/elapsed:.1f} pkt/s)")
        self.root.after(500, self.tick_status)

    def on_row_double(self, _e):
        s = self.tree.selection()
        if not s:
            return
        ip = self.tree.item(s[0], "values")[1]
        self.open_oathnet(ip)

    def on_row_right_click(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return
        self.tree.selection_set(row)
        ip = self.tree.item(row, "values")[1]
        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label=f"OathNet: Breach+Stealer for {ip}",
                         command=lambda: self.open_oathnet(ip))
        menu.add_command(label="Copy IP",
                         command=lambda: self.copy_ip_value(ip))
        menu.tk_popup(event.x_root, event.y_root)

    def copy_ip_value(self, ip):
        self.root.clipboard_clear()
        self.root.clipboard_append(ip)
        self.status.config(text=f"copied {ip}")

    def open_oathnet(self, ip):
        self.oath_win.deiconify()
        self.oath_win.lift()
        self.oath_header.config(text=f"OathNet results for {ip}")
        self.oath_summary.config(text="fetching breach + stealer…")

        self._clear_side(self.breach_frame)
        self._clear_side(self.stealer_frame)
        tk.Label(self.breach_frame._inner, text="loading breach…", fg=MUTED,
                 bg=BG, font=("Consolas", 9)).pack(anchor="w", padx=6, pady=6)
        tk.Label(self.stealer_frame._inner, text="loading stealer…", fg=MUTED,
                 bg=BG, font=("Consolas", 9)).pack(anchor="w", padx=6, pady=6)

        self._pending_counts = {}
        self._header_ip = ip

        def fetch(kind, frame):
            key = (ip, kind)
            if key in oath_cache:
                ok, data = oath_cache[key]
            else:
                ok, data = oathnet_search(kind, ip)
                oath_cache[key] = (ok, data)
            count = len(data) if (ok and isinstance(data, list)) else 0
            self.root.after(0, lambda: self._finish_side(frame, ok, data, kind, ip, count))

        threading.Thread(target=fetch, args=("breach", self.breach_frame), daemon=True).start()
        threading.Thread(target=fetch, args=("stealer", self.stealer_frame), daemon=True).start()

    def _finish_side(self, frame, ok, data, kind, ip, count):
        self._clear_side(frame)
        self._populate_side(frame, ok, data, kind, ip)
        if getattr(self, "_header_ip", None) == ip:
            self._pending_counts[kind] = count
            if len(self._pending_counts) >= 2:
                b = self._pending_counts.get("breach", 0)
                s = self._pending_counts.get("stealer", 0)
                self.oath_summary.config(
                    text=f"{b} breach record(s) · {s} stealer record(s)")

    def pump(self):
        try:
            while True:
                m = ui_q.get_nowait()
                if m[0] == "peer":
                    self.add_peer(*m[1:])
                elif m[0] == "error":
                    self.status.config(text=f"error: {m[1]}")
        except queue.Empty:
            pass
        if own_ip and "own IP: …" in self.own.cget("text"):
            self.own.config(text=f"own IP: {own_ip}")
        self.root.after(150, self.pump)

    def add_peer(self, ip, port, geo):
        self.n += 1
        isp = geo["isp"] if not geo["failed"] else "(lookup failed)"
        asn = f"AS{geo['asn']}" if geo["asn"] else ""
        tags = []
        if geo["failed"]:
            tags.append("fail")
        elif any(h in (isp or "").lower() for h in KNOWN_HOSTS):
            tags.append("vpn")
        else:
            tags.append("peer")
        self.tree.insert("", "end", values=(
            self.n, ip, port,
            geo["city"] if not geo["failed"] else "-",
            geo["region"] if not geo["failed"] else "-",
            geo["country"] if not geo["failed"] else "-",
            isp, asn, "🔍",
        ), tags=tuple(tags))
        self.counts.config(text=f"peers: {self.n}")
        if self.map and geo["lat"] is not None and geo["lon"] is not None:
            self.map.set_marker(geo["lat"], geo["lon"],
                                text=f"{ip}\n{geo['city']}, {geo['country']}\n{isp}")
            self.map.set_position(geo["lat"], geo["lon"])
            self.map.set_zoom(9)

    def on_close(self):
        stop_event.set()
        self.root.destroy()


def main():
    global VERBOSE
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--interface", default=None)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    VERBOSE = args.verbose
    root = tk.Tk()
    App(root, args.interface)
    root.mainloop()


if __name__ == "__main__":
    main()
