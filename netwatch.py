#!/usr/bin/env python3
"""
netwatch - catch internet dropouts and log speed over time.

  python3 netwatch.py run          # start monitoring (normally run by systemd)
  python3 netwatch.py status       # quick summary in the terminal
  python3 netwatch.py report       # build data/report.html + CSV files
  python3 netwatch.py speedtest    # run one speed test now and print it

Only needs Python 3.8+ and the standard `ping` / `ip` commands.
"""
import argparse
import base64
import concurrent.futures as cf
import configparser
import csv
import datetime as dt
import hashlib
import html
import http.client
import json
import os
import random
import re
import shutil
import signal
import socket
import sqlite3
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(HERE, "config.ini")

DEFAULTS = {
    "ping_interval_seconds": "5",
    "ping_timeout_seconds": "2",
    "internet_targets": "1.1.1.1, 8.8.8.8, 9.9.9.9",
    "gateway": "auto",
    "outage_after_failed_rounds": "2",
    "dns_check": "true",
    "home_dns": "auto",
    "public_dns": "1.1.1.1, 8.8.8.8",
    "dns_names": "google.com, apple.com, microsoft.com, wikipedia.org, amazon.com, netflix.com, "
                 "youtube.com, facebook.com, bing.com, cloudflare.com",
    "speedtest_interval_minutes": "60",
    "speedtest_method": "auto",
    "speedtest_server_id": "",
    "data_dir": "data",
    "keep_days": "180",
    "report_days": "7",
    "quick_check_minutes": "5",
    "quick_check_url": "https://speed.cloudflare.com/__down?bytes=5000000",
    "triggered_tests": "true",
    "trigger_min_gap_minutes": "30",
    "trigger_max_per_day": "8",
    "trigger_slow_percent": "40",
    "trigger_loss_percent": "5",
    "modem_check": "auto",
    "modem_address": "auto",
    "modem_username": "",
    "modem_password": "",
    "modem_check_seconds": "60",
}

STOP = threading.Event()
SPEEDTEST_RUNNING = threading.Event()  # quick checks pause while a full test loads the line
SPEED_NOW = threading.Event()          # set by the watcher to ask for an extra full test
TRIGGER = {"reason": None}             # why the extra test was asked for
LAST_TEST_END = [0.0]                  # when the last full test finished (its load skews pings)
WATCH_TICK = 60          # seconds between trigger checks
RECENT_WINDOW = 120      # seconds of recent pings looked at for ping/loss triggers
SETTLE_AFTER_TEST = 180  # ignore triggers this long after a full test (its own load)
SPEED_START_DELAY = 60   # first speed test this long after starting
WATCH_START_DELAY = 90   # first quick check this long after starting
QUICK_SKIP_BYTES = 1_000_000  # quick check speed is timed after the first 1 MB
MODEM_START_DELAY = 10   # first modem reading this long after starting

# Connection problems (counted as "internet not usable" for the house)
CONN_KINDS = ("internet", "router")
# DNS problems. dns_local only affects this PC (e.g. Tailscale's resolver), not the family.
DNS_KINDS = ("dns_home", "dns_all", "dns_local")
HOUSE_DOWN = ("internet", "router", "dns_home", "dns_all")
KIND_LABEL = {
    "internet": "Internet down (ISP side)",
    "router": "Router / LAN not answering",
    "dns_home": "Home DNS failing (router/ISP DNS)",
    "dns_all": "DNS failing everywhere",
    "dns_local": "This PC's DNS only (not the house)",
    "radio_5g": "5G dropped (on 4G only)",
    "modem_reboot": "Modem restarted",
    "cell_change": "Modem changed cell tower",
}
RADIO_KINDS = ("radio_5g", "modem_reboot", "cell_change")
INSTANT_KINDS = ("modem_reboot", "cell_change")  # single moments, not periods
TAILSCALE_DNS = ("100.100.100.100", "fd7a:115c:a1e0::53")


def log(msg):
    print(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S}  {msg}", flush=True)


# --------------------------------------------------------------------------- config / db

def _split(v):
    return [t.strip() for t in v.split(",") if t.strip()]


class Config:
    def __init__(self, path):
        cp = configparser.ConfigParser()
        cp["netwatch"] = DEFAULTS
        # config.local.ini (next to config.ini, never committed) overrides config.ini:
        # use it for this server's own settings and secrets such as modem_password.
        self.local_path = os.path.join(os.path.dirname(os.path.abspath(path or DEFAULT_CONFIG)),
                                       "config.local.ini")
        cp.read([p for p in (path, self.local_path) if p and os.path.exists(p)])
        c = cp["netwatch"]
        self.ping_interval = max(1.0, c.getfloat("ping_interval_seconds"))
        self.ping_timeout = max(1.0, c.getfloat("ping_timeout_seconds"))
        self.targets = _split(c.get("internet_targets"))
        self.gateway = c.get("gateway").strip()
        self.outage_rounds = max(1, c.getint("outage_after_failed_rounds"))
        self.dns_check = c.getboolean("dns_check")
        self.home_dns = c.get("home_dns").strip()
        self.public_dns = _split(c.get("public_dns"))
        self.dns_names = _split(c.get("dns_names")) or ["google.com"]
        self.speed_every = max(0.0, c.getfloat("speedtest_interval_minutes")) * 60
        self.speed_method = c.get("speedtest_method").strip().lower()
        self.speed_server = c.get("speedtest_server_id").strip()
        d = c.get("data_dir").strip()
        self.data_dir = d if os.path.isabs(d) else os.path.join(HERE, d)
        self.keep_days = c.getint("keep_days")
        self.report_days = c.getfloat("report_days")
        self.quick_every = max(0.0, c.getfloat("quick_check_minutes")) * 60
        self.quick_url = c.get("quick_check_url").strip()
        self.triggers = c.getboolean("triggered_tests")
        self.trigger_gap = max(5.0, c.getfloat("trigger_min_gap_minutes")) * 60
        self.trigger_max = max(0, c.getint("trigger_max_per_day"))
        self.trigger_slow_pct = c.getfloat("trigger_slow_percent")
        self.trigger_loss_pct = c.getfloat("trigger_loss_percent")
        self.modem_check = c.get("modem_check").strip().lower()
        self.modem_address = c.get("modem_address").strip()
        self.modem_username = c.get("modem_username").strip()
        self.modem_password = c.get("modem_password")
        self.modem_every = max(15.0, c.getfloat("modem_check_seconds"))
        self.modem_enabled = (self.modem_check != "off" and bool(self.modem_username)
                              and bool(self.modem_password))
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "netwatch.sqlite")


SCHEMA = """
CREATE TABLE IF NOT EXISTS rounds (
    ts REAL, gateway TEXT, gateway_ok INTEGER, inet_ok INTEGER, inet_total INTEGER,
    status TEXT, interval REAL);
CREATE INDEX IF NOT EXISTS rounds_ts ON rounds(ts);
CREATE TABLE IF NOT EXISTS pings (ts REAL, target TEXT, role TEXT, ok INTEGER, rtt_ms REAL);
CREATE INDEX IF NOT EXISTS pings_ts ON pings(ts);
CREATE TABLE IF NOT EXISTS dns_checks (ts REAL, path TEXT, server TEXT, name TEXT, ok INTEGER,
    ms REAL, error TEXT);
CREATE INDEX IF NOT EXISTS dns_checks_ts ON dns_checks(ts);
CREATE TABLE IF NOT EXISTS outages (id INTEGER PRIMARY KEY, start_ts REAL, end_ts REAL, kind TEXT);
CREATE INDEX IF NOT EXISTS outages_ts ON outages(start_ts);
CREATE TABLE IF NOT EXISTS speedtests (
    ts REAL, method TEXT, ok INTEGER, down_mbps REAL, up_mbps REAL, ping_ms REAL,
    jitter_ms REAL, loss_pct REAL, server TEXT, isp TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS speedtests_ts ON speedtests(ts);
CREATE TABLE IF NOT EXISTS quick_checks (ts REAL, ok INTEGER, mbps REAL, bytes INTEGER, secs REAL,
    error TEXT);
CREATE INDEX IF NOT EXISTS quick_checks_ts ON quick_checks(ts);
CREATE TABLE IF NOT EXISTS radio (ts REAL, ok INTEGER, uptime REAL, lte_rsrp REAL, lte_snr REAL,
    lte_rsrq REAL, lte_pci TEXT, lte_cell TEXT, lte_band TEXT, nr_up INTEGER, nr_rsrp REAL, nr_snr REAL,
    nr_pci TEXT, nr_band TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS radio_ts ON radio(ts);
CREATE TABLE IF NOT EXISTS modem_raw (ts REAL, endpoint TEXT, body TEXT);
"""


def connect(cfg):
    for attempt in range(10):
        try:
            db = sqlite3.connect(cfg.db_path, timeout=30)
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("UPDATE speedtests SET ok=-1, error='Skipped - Ookla says too many tests were run "
                       "from this connection' WHERE ok=0 AND (error LIKE '%Limit reached%' "
                       "OR error LIKE '%Too many requests%' OR error LIKE '%HTTP 429%')")
            db.commit()
            if "detail" not in [r[1] for r in db.execute("PRAGMA table_info(outages)")]:
                db.execute("ALTER TABLE outages ADD COLUMN detail TEXT")
                db.commit()
            if "trigger" not in [r[1] for r in db.execute("PRAGMA table_info(speedtests)")]:
                db.execute("ALTER TABLE speedtests ADD COLUMN trigger TEXT")
                db.commit()
            cols = [r[1] for r in db.execute("PRAGMA table_info(rounds)")]
            if "dns_status" not in cols:  # upgrade databases from older versions
                db.execute("ALTER TABLE rounds ADD COLUMN dns_status TEXT")
                db.commit()
            return db
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) or attempt == 9:
                raise
            time.sleep(0.5 + attempt * 0.5)


# --------------------------------------------------------------------------- pinging

def ping(host, timeout):
    """Return (ok, rtt_ms)."""
    try:
        r = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", str(int(round(timeout))), host],
            capture_output=True, text=True, timeout=timeout + 3)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return False, None
    if r.returncode != 0:
        return False, None
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", r.stdout)
    return True, (float(m.group(1)) if m else None)


def detect_gateway():
    try:
        out = subprocess.run(["ip", "route", "show", "default"],
                             capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"default via (\S+)", out)
    return m.group(1) if m else None


# --------------------------------------------------------------------------- DNS

RCODES = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def dns_query(server, name, timeout=1.0, tries=2):
    """Ask one DNS server directly for an A record. Returns (ok, ms, error)."""
    err = "timeout"
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0"
    q += struct.pack(">HH", 1, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    for _ in range(tries):
        qid = random.randint(0, 65535)
        pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            t = time.perf_counter()
            s.sendto(pkt, (server, 53))
            while True:
                data, _ = s.recvfrom(4096)
                if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == qid:
                    break
            ms = (time.perf_counter() - t) * 1000
            flags, answers = struct.unpack(">H", data[2:4])[0], struct.unpack(">H", data[6:8])[0]
            rcode = flags & 0xF
            if rcode == 0 and answers > 0:
                return True, ms, None
            return False, ms, RCODES.get(rcode, f"rcode {rcode}") if rcode else "empty answer"
        except socket.timeout:
            err = "timeout"
        except OSError as e:
            err = f"{type(e).__name__}: {e}"[:120]
        finally:
            s.close()
    return False, None, err


_SYS_DNS_POOL = cf.ThreadPoolExecutor(max_workers=4)


def system_lookup(name, timeout=3.0):
    """Look up a name the normal way (whatever this PC is set to use). (ok, ms, error)"""
    def go():
        t = time.perf_counter()
        socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
        return (time.perf_counter() - t) * 1000
    fut = _SYS_DNS_POOL.submit(go)
    try:
        return True, fut.result(timeout=timeout), None
    except cf.TimeoutError:
        return False, None, "timeout"
    except socket.gaierror as e:
        return False, None, f"{e.strerror or e}"[:120]
    except Exception as e:  # noqa
        return False, None, f"{type(e).__name__}: {e}"[:120]


def _nameservers(path):
    try:
        with open(path) as f:
            return [l.split()[1] for l in f if l.strip().startswith("nameserver") and len(l.split()) > 1]
    except OSError:
        return []


def detect_home_dns(gateway):
    """Find the DNS servers the house hands out (what the family's devices use)."""
    for path in ("/etc/resolv.pre-tailscale-backup.conf", "/etc/resolv.conf"):
        ns = [n for n in _nameservers(path)
              if n not in TAILSCALE_DNS and not n.startswith("127.") and n != "::1"]
        if ns:
            return ns[:2], path
    return ([gateway] if gateway else []), "router address"


def classify_dns(sys_ok, home_ok, public_ok):
    """home_ok/public_ok may be None when not configured."""
    if home_ok is False:
        return "dns_all" if public_ok is False and not sys_ok else "dns_home"
    if not sys_ok:
        if home_ok is None and public_ok is False:
            return "dns_all"
        return "dns_local"
    return "ok"


class OutageTracker:
    """Turns per-round results into outage rows (after N bad rounds in a row)."""
    PRIORITY = {"router": 3, "internet": 2, "dns_all": 3, "dns_home": 2, "dns_local": 1, "radio_5g": 1}

    def __init__(self, db, threshold):
        self.db, self.threshold = db, threshold
        self.streak, self.first, self.id, self.kind = 0, None, None, None

    def close(self, end_ts):
        if self.id is not None:
            self.db.execute("UPDATE outages SET end_ts=? WHERE id=?", (end_ts, self.id))
            start = self.db.execute("SELECT start_ts FROM outages WHERE id=?", (self.id,)).fetchone()[0]
            log(f"RECOVERED after {fmt_dur(end_ts - start)}: {KIND_LABEL[self.kind]}")
        self.streak, self.first, self.id, self.kind = 0, None, None, None

    def update(self, ts, bad_kind):
        if bad_kind is None:
            self.close(ts)
            return
        self.streak += 1
        if self.streak == 1:
            self.first = ts
        if self.id is None and self.streak >= self.threshold:
            cur = self.db.execute("INSERT INTO outages (start_ts, end_ts, kind) VALUES (?,?,?)",
                                  (self.first, None, bad_kind))
            self.id, self.kind = cur.lastrowid, bad_kind
            log(f"PROBLEM started: {KIND_LABEL[bad_kind]}")
        elif self.id is not None and self.PRIORITY[bad_kind] > self.PRIORITY[self.kind]:
            self.kind = bad_kind
            self.db.execute("UPDATE outages SET kind=? WHERE id=?", (bad_kind, self.id))


# --------------------------------------------------------------------------- main loop

def ping_loop(cfg):
    db = connect(cfg)
    # Close anything left open by a crash / power cut at the last round we saw.
    last = db.execute("SELECT MAX(ts) FROM rounds").fetchone()[0]
    db.execute("UPDATE outages SET end_ts=? WHERE end_ts IS NULL", (last or time.time(),))
    db.commit()

    pool = cf.ThreadPoolExecutor(max_workers=len(cfg.targets) + len(cfg.public_dns) + 6)
    conn_tr = OutageTracker(db, cfg.outage_rounds)
    dns_tr = OutageTracker(db, cfg.outage_rounds)
    gateway, gw_checked = None, 0.0
    home_dns, home_dns_src = [], ""
    home_ever_ok, home_warned, n_rounds = False, False, 0
    prev_ts = None
    next_t = time.time()
    last_prune = 0.0

    while not STOP.is_set():
        ts = time.time()
        n_rounds += 1

        # Computer was asleep / monitor paused: don't let an outage span the gap.
        if prev_ts is not None and ts - prev_ts > max(cfg.ping_interval * 3, 30):
            conn_tr.close(prev_ts)
            dns_tr.close(prev_ts)

        if cfg.gateway.lower() != "auto":
            gateway = cfg.gateway
        elif gateway is None or ts - gw_checked > 300:
            gateway, gw_checked = detect_gateway() or gateway, ts

        if cfg.dns_check and (not home_dns or n_rounds % 60 == 0):
            if cfg.home_dns.lower() == "auto":
                new, src = detect_home_dns(gateway)
            elif cfg.home_dns.lower() in ("none", "off", ""):
                new, src = [], "disabled"
            else:
                new, src = _split(cfg.home_dns), "config.ini"
            if new != home_dns:
                home_dns, home_dns_src = new, src
                log(f"Home DNS server(s): {', '.join(home_dns) or 'none'} (from {src})")

        # --- run every check in parallel
        jobs = [("ping", "gateway", gateway, None)] if gateway else []
        jobs += [("ping", "internet", t, None) for t in cfg.targets]
        if cfg.dns_check:
            name = cfg.dns_names[n_rounds % len(cfg.dns_names)]
            jobs.append(("dns", "system", "system", name))
            jobs += [("dns", "home", s, name) for s in home_dns]
            jobs += [("dns", "public", s, name) for s in cfg.public_dns]

        def run(j):
            kind, role, host, name = j
            if kind == "ping":
                return ping(host, cfg.ping_timeout)
            if role == "system":
                return system_lookup(name)
            return dns_query(host, name)
        results = list(pool.map(run, jobs))
        if STOP.is_set():
            # Shutting down: systemd stops the ping processes too, so this round's
            # failures would be fake. Don't record it.
            break

        gw_ok, inet_ok = None, 0
        dns_ok = {"system": None, "home": None, "public": None}
        for (kind, role, host, name), res in zip(jobs, results):
            if kind == "ping":
                ok, rtt = res
                db.execute("INSERT INTO pings VALUES (?,?,?,?,?)", (ts, host, role, int(ok), rtt))
                if role == "gateway":
                    gw_ok = ok
                elif ok:
                    inet_ok += 1
            else:
                ok, ms, err = res
                db.execute("INSERT INTO dns_checks VALUES (?,?,?,?,?,?,?)",
                           (ts, role, host, name, int(ok), ms, err))
                dns_ok[role] = bool(dns_ok[role]) or ok  # any server on that path answering = ok

        if inet_ok > 0:
            status = "up"
        elif gw_ok is False or gateway is None:
            status = "router"        # can't even reach the modem/router (or cable/PC issue)
        else:
            status = "internet"      # router fine, internet beyond it is down

        dns_status = None
        if cfg.dns_check and status == "up":
            if dns_ok["home"]:
                home_ever_ok = True
            if (not home_ever_ok and not home_warned and n_rounds >= 24 and dns_ok["public"]
                    and home_dns):
                home_warned = True
                log(f"WARNING: home DNS {', '.join(home_dns)} has never answered. If your devices "
                    "use a different DNS server, set home_dns in config.ini.")
            dns_status = classify_dns(bool(dns_ok["system"]), dns_ok["home"], dns_ok["public"])

        db.execute("INSERT INTO rounds (ts, gateway, gateway_ok, inet_ok, inet_total, status, "
                   "interval, dns_status) VALUES (?,?,?,?,?,?,?,?)",
                   (ts, gateway, None if gw_ok is None else int(gw_ok), inet_ok,
                    len(cfg.targets), status, cfg.ping_interval, dns_status))

        conn_tr.update(ts, None if status == "up" else status)
        # while the connection itself is down, DNS failing is expected - not a separate problem
        dns_tr.update(ts, dns_status if dns_status not in (None, "ok") else None)
        db.commit()
        prev_ts = ts

        if ts - last_prune > 86400 and cfg.keep_days > 0:
            cutoff = ts - cfg.keep_days * 86400
            for t in ("pings", "rounds", "speedtests", "dns_checks", "quick_checks", "radio", "modem_raw"):
                db.execute(f"DELETE FROM {t} WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM outages WHERE end_ts IS NOT NULL AND end_ts < ?", (cutoff,))
            db.commit()
            last_prune = ts

        next_t += cfg.ping_interval
        if next_t < time.time():
            next_t = time.time() + cfg.ping_interval
        STOP.wait(max(0.0, next_t - time.time()))

    end = prev_ts or time.time()
    conn_tr.close(end)
    dns_tr.close(end)
    db.commit()
    pool.shutdown(wait=False)


# --------------------------------------------------------------------------- speed tests

class RateLimited(RuntimeError):
    """The speed test service refused because we tested too often."""


RATE_LIMIT_HINTS = ("limit reached", "too many requests", "rate-limited", "http 429")


def pick_method(cfg):
    if cfg.speed_method in ("ookla", "speedtest-cli", "cloudflare"):
        return cfg.speed_method
    exe = shutil.which("speedtest")
    if exe:
        try:
            v = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10).stdout
            if "Ookla" in v:
                return "ookla"
        except Exception:
            pass
    if shutil.which("speedtest-cli"):
        return "speedtest-cli"
    return "cloudflare"


def run_ookla(cfg):
    cmd = ["speedtest", "--format=json", "--accept-license", "--accept-gdpr"]
    if cfg.speed_server:
        cmd += ["--server-id", cfg.speed_server]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    result, msgs = None, []
    for line in (r.stdout + "\n" + r.stderr).splitlines():
        line = line.strip()
        if not line.startswith("{"):
            if line:
                msgs.append(line)
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get("type") == "log":
            msgs.append(obj.get("message", ""))
        elif "download" in obj:
            result = obj
    if result is None:
        msg = "; ".join(dict.fromkeys(m for m in msgs if m)) or "speedtest failed"
        if any(h in msg.lower() for h in RATE_LIMIT_HINTS):
            raise RateLimited("Ookla says too many tests were run from this connection")
        if "[-3]" in msg or "Try again" in msg:
            msg = "DNS lookup failed (could not look up the test servers' names) - " + msg
        raise RuntimeError(msg[:300])
    j = result
    s = j.get("server", {})
    return dict(down_mbps=j["download"]["bandwidth"] * 8 / 1e6,
                up_mbps=j["upload"]["bandwidth"] * 8 / 1e6,
                ping_ms=j["ping"]["latency"], jitter_ms=j["ping"].get("jitter"),
                loss_pct=j.get("packetLoss"),
                server=f"{s.get('name', '')} ({s.get('location', '')})", isp=j.get("isp"))


def run_speedtest_cli(cfg):
    cmd = ["speedtest-cli", "--json", "--secure"]
    if cfg.speed_server:
        cmd += ["--server", cfg.speed_server]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[-300:] or "speedtest-cli failed")
    j = json.loads(r.stdout)
    s = j.get("server", {})
    return dict(down_mbps=j["download"] / 1e6, up_mbps=j["upload"] / 1e6, ping_ms=j.get("ping"),
                jitter_ms=None, loss_pct=None,
                server=f"{s.get('sponsor', '')} ({s.get('name', '')})",
                isp=j.get("client", {}).get("isp"))


CF_HOST = "speed.cloudflare.com"
CF_HDRS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) netwatch/1.1"}


def _cf_check(resp, what):
    if resp.status != 200:
        body = resp.read(300).decode("utf-8", "replace").strip()
        if resp.status == 429:
            raise RateLimited("Cloudflare says too many tests were run from this connection")
        raise RuntimeError(f"Cloudflare {what} returned HTTP {resp.status}")


def _cf_worker(kind, deadline, counter, lock, errors):
    """One connection that keeps downloading/uploading until the deadline.
    Uses few, large requests so Cloudflare doesn't rate-limit us (HTTP 429)."""
    try:
        conn = http.client.HTTPSConnection(CF_HOST, timeout=60)
        up_size = 2_000_000
        while time.perf_counter() < deadline:
            if kind == "down":
                conn.request("GET", "/__down?bytes=50000000", headers=CF_HDRS)
                resp = conn.getresponse()
                _cf_check(resp, "download")
                while True:
                    chunk = resp.read(128 * 1024)
                    if not chunk:
                        break
                    with lock:
                        counter[0] += len(chunk)
                    if time.perf_counter() >= deadline:
                        conn.close()
                        return
            else:
                t = time.perf_counter()
                conn.request("POST", "/__up", body=b"0" * up_size,
                             headers={**CF_HDRS, "Content-Type": "application/octet-stream"})
                resp = conn.getresponse()
                _cf_check(resp, "upload")
                resp.read()
                with lock:
                    counter[0] += up_size
                # aim for ~3 s per request -> only a handful of uploads per test
                rate = up_size / max(0.05, time.perf_counter() - t)
                up_size = int(min(40_000_000, max(1_000_000, rate * 3)))
        conn.close()
    except Exception as e:  # noqa
        errors.append(e)


def _cf_transfer(kind, seconds=10, streams=3):
    counter, lock, errors = [0], threading.Lock(), []
    t0 = time.perf_counter()
    deadline = t0 + seconds
    ths = [threading.Thread(target=_cf_worker, args=(kind, deadline, counter, lock, errors), daemon=True)
           for _ in range(streams)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(seconds + 60)
    elapsed = time.perf_counter() - t0
    if counter[0] < 200_000:  # basically nothing transferred -> don't record a fake slow result
        raise errors[0] if errors else RuntimeError(f"{kind}load transferred almost no data")
    return counter[0] * 8 / elapsed / 1e6


def run_cloudflare(cfg):
    """Built-in test against speed.cloudflare.com - no install needed (3 parallel streams)."""
    conn = http.client.HTTPSConnection(CF_HOST, timeout=15)
    lat = []
    for i in range(4):
        t = time.perf_counter()
        conn.request("GET", "/__down?bytes=0", headers=CF_HDRS)
        resp = conn.getresponse()
        _cf_check(resp, "latency check")
        resp.read()
        if i:  # first one includes connection setup
            lat.append((time.perf_counter() - t) * 1000)
    conn.close()
    jitter = statistics.mean(abs(a - b) for a, b in zip(lat, lat[1:])) if len(lat) > 1 else None
    down = _cf_transfer("down")
    up = _cf_transfer("up")
    return dict(down_mbps=down, up_mbps=up, ping_ms=statistics.median(lat), jitter_ms=jitter,
                loss_pct=None, server="Cloudflare (nearest)", isp=None)


def run_speedtest(cfg, db, why="manual"):
    method = pick_method(cfg)
    fn = {"ookla": run_ookla, "speedtest-cli": run_speedtest_cli, "cloudflare": run_cloudflare}[method]
    ts = time.time()
    SPEEDTEST_RUNNING.set()
    try:
        r = fn(cfg)
        db.execute("INSERT INTO speedtests (ts, method, ok, down_mbps, up_mbps, ping_ms, jitter_ms, "
                   "loss_pct, server, isp, error, trigger) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (ts, method, 1, r["down_mbps"], r["up_mbps"], r["ping_ms"], r["jitter_ms"],
                    r["loss_pct"], r["server"], r["isp"], None, why))
        log(f"Speed test ({method}, {why}): {r['down_mbps']:.1f} down / {r['up_mbps']:.1f} up Mbps, "
            f"ping {r['ping_ms']:.0f} ms")
        res = (True, r, method)
    except RateLimited as e:
        err = f"Skipped - {e}. Pausing speed tests for a while."
        db.execute("INSERT INTO speedtests (ts, method, ok, error, trigger) VALUES (?,?,-1,?,?)",
                   (ts, method, err, why))
        log(f"Speed test SKIPPED ({method}): {e}")
        res = (None, err, method)
    except Exception as e:
        err = (str(e) if isinstance(e, RuntimeError) else f"{type(e).__name__}: {e}")[:400]
        db.execute("INSERT INTO speedtests (ts, method, ok, error, trigger) VALUES (?,?,0,?,?)",
                   (ts, method, err, why))
        log(f"Speed test FAILED ({method}): {err}")
        res = (False, err, method)
    finally:
        SPEEDTEST_RUNNING.clear()
        LAST_TEST_END[0] = time.time()
    db.commit()
    return res


def wait_for_trigger(timeout):
    """Wait up to `timeout` seconds. Returns the reason if an extra test was asked for."""
    end = time.time() + timeout
    while not STOP.is_set():
        left = end - time.time()
        if left <= 0:
            return None
        if SPEED_NOW.wait(min(left, 5.0)):
            SPEED_NOW.clear()
            return TRIGGER["reason"]
    return None


def speed_loop(cfg):
    if cfg.speed_every <= 0:
        return
    db = connect(cfg)
    STOP.wait(SPEED_START_DELAY)  # let the ping loop settle first
    backoff = 0.0
    paused_until = 0.0      # rate-limit back-off: no tests at all before this
    next_sched = time.time()
    extra = []              # times of extra (triggered) tests in the last 24 h
    last_test = 0.0
    last_refusal_log = 0.0
    while not STOP.is_set():
        now = time.time()
        if now < next_sched:
            reason = wait_for_trigger(next_sched - now)
            if reason is None:
                continue                      # timed out (scheduled test due) or stopping
            now = time.time()
            extra = [t for t in extra if now - t < 86400]
            why_not = ("rate-limit back-off" if now < paused_until else
                       f"last test only {fmt_dur(now - last_test)} ago" if now - last_test < cfg.trigger_gap else
                       f"already {len(extra)} extra tests today" if len(extra) >= cfg.trigger_max else None)
            if why_not:
                if now - last_refusal_log > 600:  # don't repeat this every minute
                    log(f"Extra speed test wanted ({reason}) but not run: {why_not}")
                    last_refusal_log = now
                continue
            extra.append(now)
            log(f"Running an extra speed test: {reason}")
        else:
            reason = "hourly" if abs(cfg.speed_every - 3600) < 1 else "scheduled"
            if now < paused_until:
                next_sched = paused_until
                continue
            next_sched = now + cfg.speed_every
        ok = run_speedtest(cfg, db, reason)[0]
        last_test = time.time()
        SPEED_NOW.clear()  # ignore anything flagged while our own test was loading the line
        if ok is None:  # rate-limited: wait 2h, then 4h, 8h ... (max 12h) before trying again
            backoff = min(12 * 3600, backoff * 2 if backoff else 2 * 3600)
            paused_until = last_test + backoff
            next_sched = max(next_sched, paused_until)
            log(f"Next speed test in {fmt_dur(next_sched - last_test)} (rate limit back-off)")
        elif ok:
            backoff = 0.0
        # don't run a scheduled test straight after an extra one
        next_sched = max(next_sched, last_test + min(cfg.speed_every, 15 * 60))
        try:
            build_report(cfg, cfg.report_days, os.path.join(cfg.data_dir, "report.html"), quiet=True)
        except Exception as e:
            log(f"report refresh failed: {e}")


# --------------------------------------------------------------------------- quick checks

def quick_check(url, timeout=30.0):
    """Time one small download (default 5 MB). Returns (mbps, bytes, secs).

    Timed from the 1 MB mark to the end. Data that arrived before we started
    reading sits in the computer's network buffer and would make the start look
    impossibly fast; skipping the first 1 MB avoids that (and TCP's slow start)."""
    u = urllib.parse.urlsplit(url)
    Conn = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = Conn(u.netloc, timeout=timeout)
    try:
        conn.request("GET", u.path + ("?" + u.query if u.query else ""), headers=CF_HDRS)
        resp = conn.getresponse()
        if resp.status == 429:
            raise RateLimited(f"{u.netloc} says too many requests")
        if resp.status != 200:
            raise RuntimeError(f"{u.netloc} returned HTTP {resp.status}")
        t0 = time.perf_counter()
        first_t, first_len, got = None, 0, 0
        mark_t, mark_bytes = None, 0
        while True:
            chunk = resp.read(64 * 1024)
            if not chunk:
                break
            if first_t is None:
                first_t, first_len = time.perf_counter(), len(chunk)
            got += len(chunk)
            if mark_t is None and got >= QUICK_SKIP_BYTES:
                mark_t, mark_bytes = time.perf_counter(), got
            if time.perf_counter() - t0 > timeout:
                break
        end = time.perf_counter()
    finally:
        conn.close()
    if got < 100_000 or first_t is None:
        raise RuntimeError("almost no data received")
    if mark_t is not None and got - mark_bytes >= 500_000:
        return (got - mark_bytes) * 8 / max(end - mark_t, 1e-3) / 1e6, got, end - t0
    # small download: fall back to first byte -> last byte
    return (got - first_len) * 8 / max(end - first_t, 1e-3) / 1e6, got, end - t0


def run_quick_check(cfg, db):
    """Run and record one quick check. Returns (status, mbps): 1 ok, 0 failed, -1 rate-limited."""
    ts = time.time()
    try:
        mbps, nbytes, secs = quick_check(cfg.quick_url)
        db.execute("INSERT INTO quick_checks VALUES (?,?,?,?,?,?)", (ts, 1, mbps, nbytes, secs, None))
        res = (1, mbps)
    except RateLimited as e:
        db.execute("INSERT INTO quick_checks VALUES (?,?,?,?,?,?)", (ts, -1, None, None, None, str(e)))
        log(f"Quick check skipped: {e} - pausing quick checks for an hour")
        res = (-1, None)
    except Exception as e:  # noqa
        err = (str(e) if isinstance(e, RuntimeError) else f"{type(e).__name__}: {e}")[:200]
        db.execute("INSERT INTO quick_checks VALUES (?,?,?,?,?,?)", (ts, 0, None, None, None, err))
        res = (0, None)
    db.commit()
    return res


def request_speedtest(reason):
    TRIGGER["reason"] = reason
    SPEED_NOW.set()


class Baselines:
    """What 'normal' looks like over the last 24 h (refreshed every 15 min)."""
    def __init__(self):
        self.at, self.ping, self.quick = 0.0, None, None

    def refresh(self, db, now):
        if now - self.at < 900:
            return
        self.at = now
        r = [x[0] for x in db.execute(
            "SELECT rtt_ms FROM pings WHERE role='internet' AND ok=1 AND rtt_ms IS NOT NULL "
            "AND ts BETWEEN ? AND ?", (now - 86400, now - 900))]
        self.ping = statistics.median(r) if len(r) >= 500 else None
        q = [x[0] for x in db.execute(
            "SELECT mbps FROM quick_checks WHERE ok=1 AND ts BETWEEN ? AND ?", (now - 86400, now - 60))]
        self.quick = statistics.median(q) if len(q) >= 12 else None


def quick_is_slow(cfg, base, mbps):
    return mbps is not None and bool(base.quick) and mbps < base.quick * cfg.trigger_slow_pct / 100


def check_triggers(cfg, db, base, now, quick=None):
    """Return a reason for an extra speed test, or None.
    quick = the quick check readings just taken (a slow one is re-checked before it counts)."""
    if SPEEDTEST_RUNNING.is_set() or now - LAST_TEST_END[0] < SETTLE_AFTER_TEST:
        return None  # our own test is (or just was) loading the line
    if quick and all(quick_is_slow(cfg, base, q) for q in quick):
        shown = " and ".join(f"{q:.0f}" for q in quick)
        what = "quick checks slow twice" if len(quick) > 1 else "quick check slow"
        return f"{what}: {shown} Mbps (usually {base.quick:.0f})"
    # last 2 minutes of the 5-second checks - only while the connection itself is up
    # need most of the window's checks to have happened (scales with ping_interval_seconds)
    need = max(3, int(0.6 * RECENT_WINDOW / cfg.ping_interval))
    rounds = db.execute("SELECT status FROM rounds WHERE ts > ?", (now - RECENT_WINDOW,)).fetchall()
    if len(rounds) < need or any(r[0] != "up" for r in rounds):
        return None  # dropouts are logged separately; a speed test now would just fail
    pings = db.execute("SELECT ok, rtt_ms FROM pings WHERE role='internet' AND ts > ?",
                       (now - RECENT_WINDOW,)).fetchall()
    if len(pings) < need * max(1, len(cfg.targets)) // 2:
        return None
    lost = sum(1 for ok, _ in pings if not ok)
    if lost >= 3 and 100 * lost / len(pings) >= cfg.trigger_loss_pct:
        return f"packet loss: {100 * lost / len(pings):.0f}% over {fmt_dur(RECENT_WINDOW)}"
    rtts = [r for ok, r in pings if ok and r is not None]
    if base.ping and len(rtts) >= need:
        med = statistics.median(rtts)
        if med > max(base.ping * 2, base.ping + 30):
            return f"high ping: {med:.0f} ms (usually {base.ping:.0f})"
    return None


def watch_loop(cfg):
    """Once a minute: run the quick check when due, and look for signs worth a full speed test."""
    if (cfg.quick_every <= 0 or not cfg.quick_url) and not cfg.triggers:
        return
    db = connect(cfg)
    base = Baselines()
    STOP.wait(WATCH_START_DELAY)  # start a little after the first speed test
    pause_until, next_quick = 0.0, time.time()
    while not STOP.is_set():
        start = time.time()
        quick = None
        if cfg.quick_every > 0 and cfg.quick_url and start >= next_quick:
            next_quick = start + cfg.quick_every
            if start >= pause_until and not SPEEDTEST_RUNNING.is_set():
                status, first = run_quick_check(cfg, db)
                if status == -1:
                    pause_until = time.time() + 3600
                elif first is not None:
                    quick = (first,)
                    base.refresh(db, start)
                    if cfg.triggers and quick_is_slow(cfg, base, first):
                        # one slow reading is often a blip on that single connection (or
                        # someone else using the line) - only believe it if it happens again
                        status2, second = run_quick_check(cfg, db)
                        quick = (first, second) if second is not None else None
                        if second is not None and not quick_is_slow(cfg, base, second):
                            log(f"Quick check slow ({first:.0f} Mbps) but the re-check was fine "
                                f"({second:.0f} Mbps) - ignored")
        if cfg.triggers and cfg.speed_every > 0:
            try:
                base.refresh(db, start)
                reason = check_triggers(cfg, db, base, time.time(), quick)
                if reason:
                    request_speedtest(reason)
            except Exception as e:  # noqa - never let the watcher die
                log(f"trigger check failed: {e}")
        STOP.wait(max(min(5.0, WATCH_TICK), WATCH_TICK - (time.time() - start)))


# --------------------------------------------------------------------------- modem (Nokia FastMile)
#
# Reads the radio status of a Nokia FastMile 5G gateway the same way its own web
# page does. Read-only: it never changes a setting. The login replicates the web
# app's (login_web_app.cgi): fetch a nonce, then send SHA-256 hashes - the
# password itself is never sent. Checked against the gateway's own JavaScript.

class ModemLoginFailed(RuntimeError):
    """The modem refused the username/password."""


def _b64url_escape(s):  # the web app's variant: + -> -, / -> _, = -> .
    return s.replace("+", "-").replace("/", "_").replace("=", ".")


def _sha256b64(a, b):
    return base64.b64encode(hashlib.sha256(f"{a}:{b}".encode("utf-8")).digest()).decode()


def fastmile_login_body(user, pw, nonce, random_key, enckey_b64, enciv_b64):
    sha256url = lambda a, b: _b64url_escape(_sha256b64(a, b))
    return ("userhash=" + sha256url(user, nonce) + "&RandomKeyhash=" + sha256url(random_key, nonce)
            + "&response=" + sha256url(_sha256b64(user, pw), nonce)
            + "&nonce=" + _b64url_escape(nonce)
            + "&enckey=" + _b64url_escape(enckey_b64) + "&enciv=" + _b64url_escape(enciv_b64))


class FastMile:
    RADIO = "fastmile_radio_status_web_app.cgi"
    STATS = "fastmile_statistics_status_web_app.cgi"
    DASH = "dashboard_device_info_status_web_app.cgi"
    MIN_RELOGIN = 120  # never log in more often than this (protects against lockouts)

    def __init__(self, host, user, pw, timeout=10):
        self.host, self.user, self.pw, self.timeout = host, user, pw, timeout
        self.cookies, self.logged_in, self.last_login = {}, False, 0.0

    def _request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.host, timeout=self.timeout)
        try:
            hdrs = {"User-Agent": CF_HDRS["User-Agent"], "Accept": "application/json, text/plain, */*"}
            if self.cookies:
                hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            if body is not None:
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, "/" + path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            for h in resp.msg.get_all("Set-Cookie") or []:
                for part in h.split(";"):
                    if "=" not in part:
                        continue
                    k, v = (x.strip() for x in part.split("=", 1))
                    if k.lower() in ("expires", "path", "domain", "max-age", "samesite"):
                        continue
                    if v in ("", "deleted"):
                        self.cookies.pop(k, None)
                    else:
                        self.cookies[k] = v
            return resp.status, data.decode("utf-8", "replace")
        finally:
            conn.close()

    def login(self):
        if time.time() - self.last_login < self.MIN_RELOGIN:
            raise RuntimeError("modem session ended again within 2 minutes - waiting before logging in")
        self.last_login = time.time()
        self.cookies.clear()
        self.logged_in = False
        st, txt = self._request("GET", "login_web_app.cgi?nonce")
        try:
            n = json.loads(txt)
        except ValueError:
            raise RuntimeError(f"unexpected reply to the login nonce request (HTTP {st})")
        if not n.get("nonce"):
            raise RuntimeError("modem gave no login nonce")
        rnd = lambda: base64.b64encode(os.urandom(16)).decode()
        body = fastmile_login_body(self.user, self.pw, n["nonce"], n.get("randomKey", ""), rnd(), rnd())
        st, txt = self._request("POST", "login_web_app.cgi", body)
        try:
            r = json.loads(txt)
        except ValueError:
            raise RuntimeError(f"unexpected reply to login (HTTP {st})")
        if r.get("result") != 0:
            raise ModemLoginFailed(r.get("error_msg") or
                                   f"username/password refused (failed attempts so far: {r.get('failurecount', '?')})")
        if r.get("sid") and "sid" not in self.cookies:
            self.cookies["sid"] = str(r["sid"])
        self.logged_in = True

    def get_json(self, path):
        if not self.logged_in:
            self.login()
        st, txt = self._request("GET", path)
        if st in (301, 302, 401, 403):  # session expired -> log in again (rate-limited)
            self.logged_in = False
            self.login()
            st, txt = self._request("GET", path)
        if st != 200:
            raise RuntimeError(f"{path} returned HTTP {st}")
        try:
            return json.loads(txt)
        except ValueError:
            raise RuntimeError(f"{path} didn't return data")

    def logout(self):
        if self.logged_in:
            try:
                self._request("GET", "login_web_app.cgi?out")
            except Exception:  # noqa
                pass
        self.logged_in = False


def _num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x


def _first_stat(d, key):
    v = d.get(key)
    if isinstance(v, list) and v and isinstance(v[0], dict):
        return v[0].get("stat", v[0])
    return {}


def _walk_dicts(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from _walk_dicts(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk_dicts(v)


def parse_fastmile(radio, stats=None, dash=None):
    """Pull the readings out of the gateway's status pages (layouts seen on a 5G-24W-A)."""
    lte, nr = _first_stat(radio, "cell_LTE_stats_cfg"), _first_stat(radio, "cell_5G_stats_cfg")
    r = dict(lte_rsrp=_num(lte.get("RSRPCurrent")), lte_snr=_num(lte.get("SNRCurrent")),
             lte_rsrq=_num(lte.get("RSRQCurrent")), lte_pci=lte.get("PCI"), lte_cell=lte.get("Cellid"),
             lte_band=lte.get("Band"), nr_rsrp=_num(nr.get("RSRPCurrent")), nr_snr=_num(nr.get("SNRCurrent")),
             nr_pci=nr.get("PCI"), nr_band=nr.get("Band"), uptime=None)
    # The statistics page has band and RSRQ; match its sections to 4G/5G by PCI
    for d in _walk_dicts(stats or {}):
        if "PCI" not in d and "RSRQCurrent" not in d and "Band" not in d:
            continue
        is_lte = (str(d.get("PCI")) == str(r["lte_pci"]) and r["lte_pci"] is not None) or "RSRQCurrent" in d \
            or "Cellid" in d
        is_nr = str(d.get("PCI")) == str(r["nr_pci"]) and r["nr_pci"] is not None and not is_lte
        tgt = "lte" if is_lte else "nr" if is_nr else None
        if not tgt:
            continue
        for key, field in (("Band", "band"), ("RSRQCurrent", "rsrq"), ("Cellid", "cell")):
            if d.get(key) not in (None, "") and r.get(f"{tgt}_{field}") in (None, ""):
                r[f"{tgt}_{field}"] = _num(d[key]) if field == "rsrq" else d[key]
    link5 = None
    if dash:
        st = (dash.get("device_app_status") or [{}])[0]
        r["uptime"] = _num(st.get("UpTime"))
        ls = (dash.get("link_status_5G") or [{}])[0].get("linkStatus")
        link5 = _num(ls)
        if r["nr_rsrp"] is None and link5 is not None:
            r["nr_rsrp"] = link5
    rsrp = r["nr_rsrp"]
    r["nr_up"] = int(rsrp is not None and -140 < rsrp < -30 and (dash is None or link5 is not None))
    for k in ("lte_pci", "nr_pci", "lte_band", "nr_band", "lte_cell"):
        r[k] = None if r[k] in (None, "") else str(r[k])
    return r


def _strip_private(endpoint, data):
    """Keep only radio/link fields from raw snapshots (no device list, serial numbers, APN logins)."""
    if endpoint == FastMile.DASH:
        keep = {k: data.get(k) for k in ("link_status_5G", "link_status_LTE")}
        keep["UpTime"] = ((data.get("device_app_status") or [{}])[0]).get("UpTime")
        return keep
    if endpoint == FastMile.RADIO:
        return {k: v for k, v in data.items() if k != "apn_cfg"}
    return data


def _shape(o):
    if isinstance(o, dict):
        return "{" + ",".join(f"{k}:{_shape(v)}" for k, v in sorted(o.items())) + "}"
    if isinstance(o, list):
        return "[" + ",".join(_shape(v) for v in o[:3]) + "]"
    return ""


def modem_loop(cfg):
    if not cfg.modem_enabled:
        if cfg.modem_check == "on":
            log("Modem readings: set modem_username and modem_password in config.local.ini to enable")
        return
    db = connect(cfg)
    STOP.wait(MODEM_START_DELAY)
    host = cfg.modem_address if cfg.modem_address.lower() != "auto" else (detect_gateway() or "192.168.1.1")
    fm = FastMile(host, cfg.modem_username, cfg.modem_password)
    tr5 = OutageTracker(db, 2)
    prev, prev_ts, blocked_until, last_err, raw_at, raw_shape = None, None, 0.0, None, {}, {}
    log(f"Modem readings: reading {host} every {cfg.modem_every:g}s as '{cfg.modem_username}'")
    while not STOP.is_set():
        start = time.time()
        if prev_ts and start - prev_ts > max(cfg.modem_every * 3, 180):
            tr5.close(prev_ts)  # don't let a 5G-down period span a gap in readings
        if start >= blocked_until:
            try:
                radio = fm.get_json(FastMile.RADIO)
                pages = {FastMile.RADIO: radio}
                for ep in (FastMile.STATS, FastMile.DASH):
                    try:
                        pages[ep] = fm.get_json(ep)
                    except ModemLoginFailed:
                        raise
                    except Exception:  # noqa - extra pages are optional
                        pages[ep] = None
                r = parse_fastmile(radio, pages[FastMile.STATS], pages[FastMile.DASH])
                ts = time.time()
                db.execute("INSERT INTO radio (ts, ok, uptime, lte_rsrp, lte_snr, lte_rsrq, lte_pci, lte_cell, "
                           "lte_band, nr_up, nr_rsrp, nr_snr, nr_pci, nr_band) VALUES "
                           "(?,1,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (ts, r["uptime"], r["lte_rsrp"], r["lte_snr"], r["lte_rsrq"], r["lte_pci"],
                            r["lte_cell"], r["lte_band"], r["nr_up"], r["nr_rsrp"], r["nr_snr"], r["nr_pci"],
                            r["nr_band"]))
                # raw snapshots: first time, hourly, and whenever a page's layout changes
                for ep, data in pages.items():
                    if data is None:
                        continue
                    shape = _shape(data)
                    if ts - raw_at.get(ep, 0) > 3600 or shape != raw_shape.get(ep):
                        db.execute("INSERT INTO modem_raw VALUES (?,?,?)",
                                   (ts, ep, json.dumps(_strip_private(ep, data))))
                        raw_at[ep], raw_shape[ep] = ts, shape
                # events
                if r["uptime"]:
                    boot = ts - r["uptime"]
                    if not db.execute("SELECT 1 FROM outages WHERE kind='modem_reboot' AND ABS(start_ts-?) < 300",
                                      (boot,)).fetchone():
                        db.execute("INSERT INTO outages (start_ts, end_ts, kind, detail) VALUES (?,?,?,?)",
                                   (boot, boot, "modem_reboot", f"up {fmt_dur(r['uptime'])} when first seen"
                                    if prev is None else "noticed by netwatch"))
                        if prev is not None:
                            log(f"Modem restarted at {fmt_ts(boot)}")
                if prev is not None:
                    changes = []
                    if r["lte_cell"] != prev["lte_cell"] or r["lte_pci"] != prev["lte_pci"]:
                        changes.append(f"4G {prev['lte_cell'] or '?'}/{prev['lte_pci']} → "
                                       f"{r['lte_cell'] or '?'}/{r['lte_pci']}")
                    if r["nr_up"] and prev["nr_up"] and r["nr_pci"] != prev["nr_pci"]:
                        changes.append(f"5G PCI {prev['nr_pci']} → {r['nr_pci']}")
                    if changes and r["lte_pci"] is not None and prev["lte_pci"] is not None:
                        db.execute("INSERT INTO outages (start_ts, end_ts, kind, detail) VALUES (?,?,?,?)",
                                   (ts, ts, "cell_change", "; ".join(changes)))
                        log(f"Modem changed cell: {'; '.join(changes)}")
                lte_ok = r["lte_rsrp"] is not None
                tr5.update(ts, "radio_5g" if lte_ok and not r["nr_up"] else None)
                db.commit()
                if prev is None or last_err:
                    log(f"Modem readings OK: 4G {r['lte_rsrp']} dBm SNR {r['lte_snr']}, "
                        f"5G {'up' if r['nr_up'] else 'DOWN'} {r['nr_rsrp']} dBm SNR {r['nr_snr']}")
                prev, prev_ts, last_err = r, ts, None
            except ModemLoginFailed as e:
                blocked_until = time.time() + 6 * 3600
                msg = (f"Modem login FAILED: {e}. Not trying again for 6 hours so the modem doesn't lock "
                       "the account - check modem_username / modem_password in config.local.ini, then "
                       "restart netwatch.")
                log(msg)
                db.execute("INSERT INTO radio (ts, ok, error) VALUES (?,0,?)", (time.time(), msg[:300]))
                db.commit()
                last_err = msg
            except Exception as e:  # noqa - modem unreachable, session trouble, odd reply...
                err = (str(e) if isinstance(e, RuntimeError) else f"{type(e).__name__}: {e}")[:200]
                db.execute("INSERT INTO radio (ts, ok, error) VALUES (?,0,?)", (time.time(), err))
                db.commit()
                if "within 2 minutes" in err:
                    pass  # just the login rate limit while the real problem continues - already logged
                elif err != last_err:
                    log(f"Modem readings failed: {err} (logged once until it changes or recovers)")
                    last_err = err
        STOP.wait(max(min(5.0, cfg.modem_every), cfg.modem_every - (time.time() - start)))
    if prev_ts:
        tr5.close(prev_ts)
        db.commit()
    fm.logout()


# --------------------------------------------------------------------------- helpers

def is_extra(why):
    return bool(why) and why not in ("hourly", "scheduled", "manual")


def fmt_dur(sec):
    sec = int(round(sec or 0))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60:02d}s"
    return f"{sec // 3600}h {(sec % 3600) // 60:02d}m"


def fmt_ts(ts, fmt="%a %d %b %H:%M:%S"):
    return dt.datetime.fromtimestamp(ts).strftime(fmt)


def segments_from_rounds(rounds):
    """rounds: [(ts, status, interval)] -> merged [(start, end, status)]; gaps = not monitored."""
    segs = []
    for ts, status, iv in rounds:
        end = ts + (iv or 5)
        if segs and segs[-1][2] == status and ts - segs[-1][1] <= (iv or 5) * 2:
            segs[-1][1] = end
        else:
            if segs and ts - segs[-1][1] <= (iv or 5) * 2:
                segs[-1][1] = ts  # butt segments together
            segs.append([ts, end, status])
    return segs


VIEW_STATUS = ("CASE WHEN status='up' AND dns_status IN ('dns_home','dns_all','dns_local') "
               "THEN dns_status ELSE status END")


def summarize(db, t0, t1):
    now = time.time()
    rounds = db.execute(f"SELECT ts, {VIEW_STATUS}, interval FROM rounds WHERE ts>=? AND ts<? "
                        "ORDER BY ts", (t0, t1)).fetchall()
    segs = segments_from_rounds(rounds)
    monitored = sum(e - s for s, e, _ in segs)
    down = sum(e - s for s, e, st in segs if st in HOUSE_DOWN)
    local_dns = sum(e - s for s, e, st in segs if st == "dns_local")
    outs = db.execute(
        "SELECT start_ts, COALESCE(end_ts, ?), kind, detail FROM outages "
        "WHERE start_ts<? AND COALESCE(end_ts, ?)>=? ORDER BY start_ts",
        (now, t1, now, t0)).fetchall()
    sts = db.execute("SELECT ts, method, ok, down_mbps, up_mbps, ping_ms, jitter_ms, loss_pct, "
                     "server, isp, error, trigger FROM speedtests WHERE ts>=? AND ts<? ORDER BY ts",
                     (t0, t1)).fetchall()
    okst = [s for s in sts if s[2] == 1]
    quick = db.execute("SELECT ts, ok, mbps FROM quick_checks WHERE ts>=? AND ts<? ORDER BY ts",
                       (t0, t1)).fetchall()
    pk = db.execute("SELECT COUNT(*), SUM(ok) FROM pings WHERE role='internet' AND ts>=? AND ts<?",
                    (t0, t1)).fetchone()
    # DNS success per path, only counting moments when the connection itself was up
    dns = {}
    for path, server, ok, ms in db.execute(
            "SELECT d.path, d.server, d.ok, d.ms FROM dns_checks d JOIN rounds r ON r.ts = d.ts "
            "WHERE d.ts>=? AND d.ts<? AND r.status='up'", (t0, t1)):
        x = dns.setdefault(path, {"n": 0, "fail": 0, "ms": [], "servers": set()})
        x["n"] += 1
        x["fail"] += 0 if ok else 1
        x["servers"].add(server)
        if ok and ms is not None:
            x["ms"].append(ms)
    radio = db.execute("SELECT ts, lte_rsrp, lte_snr, lte_rsrq, nr_up, nr_rsrp, nr_snr, lte_band, nr_band, "
                       "lte_cell, lte_pci, nr_pci FROM radio WHERE ok=1 AND ts>=? AND ts<? ORDER BY ts",
                       (t0, t1)).fetchall()
    radio_err = db.execute("SELECT COUNT(*) FROM radio WHERE ok=0 AND ts>=? AND ts<?", (t0, t1)).fetchone()[0]
    return dict(rounds=rounds, segs=segs, monitored=monitored, down=down, local_dns=local_dns,
                radio=radio, radio_err=radio_err, radio_outs=[o for o in outs if o[2] in RADIO_KINDS],
                outages=outs, conn_outs=[o for o in outs if o[2] in CONN_KINDS],
                dns_outs=[o for o in outs if o[2] in DNS_KINDS], dns=dns,
                speedtests=sts, ok_tests=okst, quick=quick,
                ping_total=pk[0] or 0, ping_lost=(pk[0] or 0) - (pk[1] or 0))


PATH_LABEL = {"home": "Home DNS (what family devices use)", "public": "Public DNS (1.1.1.1 / 8.8.8.8)",
              "system": "This PC's normal lookup (via Tailscale if installed)"}


# --------------------------------------------------------------------------- status

def cmd_status(cfg):
    db = connect(cfg)
    now = time.time()
    last = db.execute("SELECT ts, status, gateway, inet_ok, inet_total, dns_status FROM rounds "
                      "ORDER BY ts DESC LIMIT 1").fetchone()
    if not last:
        print("No data yet. Is the monitor running?  (sudo systemctl status netwatch)")
        return
    age = now - last[0]
    print(f"Last check: {fmt_ts(last[0])} ({fmt_dur(age)} ago)"
          + ("   <-- monitor looks STOPPED" if age > cfg.ping_interval * 6 else ""))
    print(f"  connection: {last[1].upper()}   router {last[2]}   internet hosts answering {last[3]}/{last[4]}")
    print(f"  DNS: {KIND_LABEL.get(last[5], 'OK') if last[5] else 'not checked'}")
    for st, kind in db.execute("SELECT start_ts, kind FROM outages WHERE end_ts IS NULL"):
        print(f"  ONGOING: {KIND_LABEL[kind]} since {fmt_ts(st)} ({fmt_dur(now - st)})")
    s = None
    for label, span in (("Last 24 hours", 86400), ("Last 7 days", 7 * 86400)):
        s = summarize(db, now - span, now)
        up = 100 * (1 - s["down"] / s["monitored"]) if s["monitored"] else 0
        print(f"\n{label}: monitored {fmt_dur(s['monitored'])}, internet usable {up:.2f}%")
        print(f"  connection dropouts: {len(s['conn_outs'])}   DNS failures: {len(s['dns_outs'])}   "
              f"total unusable: {fmt_dur(s['down'])}")
        for path in ("home", "public", "system"):
            x = s["dns"].get(path)
            if x and x["n"]:
                med = f", median {statistics.median(x['ms']):.0f} ms" if x["ms"] else ""
                print(f"  {PATH_LABEL[path]}: {100 * x['fail'] / x['n']:.2f}% failed{med}")
        if s["ok_tests"]:
            d = [t[3] for t in s["ok_tests"]]
            u = [t[4] for t in s["ok_tests"]]
            n_skip = sum(1 for t in s["speedtests"] if t[2] == -1)
            n_fail = len(s["speedtests"]) - len(s["ok_tests"]) - n_skip
            print(f"  speed tests: {len(s['ok_tests'])} ok, {n_fail} failed, {n_skip} skipped (rate limit); "
                  f"download avg {statistics.mean(d):.1f} (min {min(d):.1f}) Mbps, "
                  f"upload avg {statistics.mean(u):.1f} (min {min(u):.1f}) Mbps")
        rad = s["radio"]
        if rad:
            up5 = 100 * sum(1 for x in rad if x[4]) / len(rad)
            med = lambda i: statistics.median([x[i] for x in rad if x[i] is not None] or [0])
            print(f"  modem radio: 5G connected {up5:.1f}% of {len(rad)} readings; 4G {med(1):.0f} dBm "
                  f"SNR {med(2):.0f}; 5G {med(5):.0f} dBm SNR {med(6):.0f}; "
                  f"{sum(1 for o in s['radio_outs'] if o[2] == 'cell_change')} cell changes")
        elif s["radio_err"]:
            print(f"  modem radio: {s['radio_err']} failed readings (see: journalctl -u netwatch | grep Modem)")
        q = [x[2] for x in s["quick"] if x[1] == 1]
        if q:
            print(f"  quick checks (5 MB every {cfg.quick_every / 60:g} min): {len(q)} ok, "
                  f"median {statistics.median(q):.0f} Mbps, lowest {min(q):.0f} Mbps")
    extra = [t for t in s["speedtests"] if is_extra(t[11])] if s else []
    if extra:
        print("\nRecent extra speed tests:")
        for t in extra[-5:]:
            res = f"{t[3]:.0f}/{t[4]:.0f} Mbps" if t[2] == 1 else "failed/skipped"
            print(f"  {fmt_ts(t[0])}  {res:>14}  {t[11]}")
    if s and s["outages"]:
        print("\nRecent problems:")
        for st, e, k, det in s["outages"][-10:]:
            length = "" if k in INSTANT_KINDS else fmt_dur(e - st)
            print(f"  {fmt_ts(st)}  {length:>9}  {KIND_LABEL[k]}" + (f" ({det})" if det else ""))


# --------------------------------------------------------------------------- report

COL = {"up": "#2e9e5b", "internet": "#d64545", "router": "#e8902a", "none": "#e4e4e4",
       "dns_home": "#8e44ad", "dns_all": "#4a235a", "dns_local": "#9fb3c8",
       "radio_5g": "#c99a06", "modem_reboot": "#555555", "cell_change": "#6b8bb5",
       "lte": "#2f6fd6", "nr": "#c2410c",
       "down": "#2f6fd6", "upload": "#8a4fd1", "quick": "#9aa5b1", "extra": "#e8902a", "grid": "#e9e9e9", "text": "#444"}
PATH_COL = {"home": "#8e44ad", "public": "#2f6fd6", "system": "#7a7a7a"}


def time_ticks(t0, t1):
    span = t1 - t0
    step_h = 24 if span > 3 * 86400 else (6 if span > 86400 else 3)
    d = dt.datetime.fromtimestamp(t0).replace(minute=0, second=0, microsecond=0)
    if step_h == 24:
        d = d.replace(hour=0)
    else:
        d = d.replace(hour=(d.hour // step_h) * step_h)
    out = []
    while d.timestamp() <= t1:
        if d.timestamp() >= t0:
            out.append((d.timestamp(), d.strftime("%a %d" if step_h == 24 else "%a %H:%M")))
        d += dt.timedelta(hours=step_h)
    return out


def svg_line_chart(series, t0, t1, ylabel, height=240, bars=None, ymax=None, ymin=0.0):
    """series: [(name, color, [(ts, y)], dots)]; bars: [(ts_start, ts_end, frac0to1, color)]"""
    W, H, L, R, T, B = 960, height, 56, 12, 14, 28
    pw, ph = W - L - R, H - T - B
    ys = [y for _, _, pts, _ in series for _, y in pts if y is not None]
    top = ymax if ymax is not None else (max(ys) * 1.1 if ys else 1)
    top = top if top > ymin else ymin + 1
    x = lambda t: L + (t - t0) / (t1 - t0) * pw
    y = lambda v: T + ph - (v - ymin) / (top - ymin) * ph
    o = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img">']
    for i in range(5):
        v = ymin + (top - ymin) * i / 4
        o.append(f'<line x1="{L}" x2="{W - R}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="{COL["grid"]}"/>')
        o.append(f'<text x="{L - 6}" y="{y(v) + 4:.1f}" text-anchor="end" class="ax">{v:.0f}</text>')
    for tt, lab in time_ticks(t0, t1):
        o.append(f'<line x1="{x(tt):.1f}" x2="{x(tt):.1f}" y1="{T}" y2="{T + ph}" stroke="{COL["grid"]}"/>')
        o.append(f'<text x="{x(tt):.1f}" y="{H - 8}" text-anchor="middle" class="ax">{lab}</text>')
    o.append(f'<text x="12" y="{T + ph / 2}" transform="rotate(-90 12 {T + ph / 2})" '
             f'text-anchor="middle" class="ax">{html.escape(ylabel)}</text>')
    for s, e, frac, color in bars or []:
        bw = max(1.5, x(e) - x(s))
        o.append(f'<rect x="{x(s):.1f}" y="{T + ph * (1 - frac):.1f}" width="{bw:.1f}" '
                 f'height="{ph * frac:.1f}" fill="{color}" opacity="0.55"/>')
    for name, color, pts, dots in series:
        path, pen = [], "M"
        for t, v in pts:
            if v is None:
                pen = "M"
                continue
            path.append(f"{pen}{x(t):.1f},{y(max(ymin, min(v, top))):.1f}")
            pen = "L"
        if path and dots != "only":
            o.append(f'<path d="{" ".join(path)}" fill="none" stroke="{color}" stroke-width="1.6"/>')
        if dots:
            for t, v in pts:
                if v is not None:
                    o.append(f'<circle cx="{x(t):.1f}" cy="{y(max(ymin, min(v, top))):.1f}" r="2.6" fill="{color}">'
                             f'<title>{fmt_ts(t)}: {v:.1f}</title></circle>')
    o.append("</svg>")
    leg = " ".join(f'<span><i style="background:{c}"></i>{html.escape(n)}</span>' for n, c, _, _ in series)
    return f'<div class="legend">{leg}</div>' + "".join(o)


def svg_day_timeline(segs, t0, t1):
    day0 = dt.datetime.fromtimestamp(t0).replace(hour=0, minute=0, second=0, microsecond=0)
    days = []
    d = day0
    while d.timestamp() < t1:
        days.append(d)
        d += dt.timedelta(days=1)
    W, L, R, RH = 960, 86, 12, 22
    H = 24 + RH * len(days)
    pw = W - L - R
    o = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img">']
    for h in range(0, 25, 3):
        xx = L + h / 24 * pw
        anchor = "end" if h == 24 else "middle"
        o.append(f'<text x="{xx:.1f}" y="12" text-anchor="{anchor}" class="ax">{h:02d}:00</text>')
    for i, d in enumerate(reversed(days)):  # newest day on top
        ds, de = d.timestamp(), (d + dt.timedelta(days=1)).timestamp()
        yy = 20 + i * RH
        o.append(f'<text x="{L - 8}" y="{yy + 14}" text-anchor="end" class="ax">{d:%a %d %b}</text>')
        o.append(f'<rect x="{L}" y="{yy}" width="{pw}" height="{RH - 5}" fill="{COL["none"]}"/>')
        for s, e, st in segs:
            if e <= ds or s >= de:
                continue
            a, b = max(s, ds), min(e, de)
            xa = L + (a - ds) / 86400 * pw
            wb = max(1.2 if st != "up" else 0.3, (b - a) / 86400 * pw)
            label = KIND_LABEL.get(st, "Working")
            o.append(f'<rect x="{xa:.2f}" y="{yy}" width="{wb:.2f}" height="{RH - 5}" fill="{COL[st]}">'
                     f'<title>{label}: {fmt_ts(a, "%H:%M:%S")} – {fmt_ts(b, "%H:%M:%S")} ({fmt_dur(b - a)})'
                     f'</title></rect>')
        for h in range(3, 24, 3):
            xx = L + h / 24 * pw
            o.append(f'<line x1="{xx:.1f}" x2="{xx:.1f}" y1="{yy}" y2="{yy + RH - 5}" '
                     f'stroke="#fff" stroke-opacity="0.6"/>')
    o.append("</svg>")
    return "".join(o)


def _rate(kind, v):
    if v is None:
        return ""
    steps = {"rsrp": [(-80, "excellent"), (-90, "good"), (-100, "fair")],
             "snr": [(20, "excellent"), (13, "good"), (0, "fair")],
             "rsrq": [(-10, "excellent"), (-15, "fair")]}[kind]
    for limit, word in steps:
        if v >= limit:
            return word
    return "poor"


def build_radio_section(s, t0, t1, bucket):
    rad = s["radio"]
    if not rad and not s["radio_err"]:
        return ""
    if not rad:
        return (f"<h2>Modem radio (4G / 5G signal)</h2><div class='panel'><p class='bad'>"
                f"{s['radio_err']:,} failed attempts to read the modem and no readings yet – check "
                f"<code>journalctl -u netwatch | grep Modem</code>.</p></div>")
    rb = {}
    for row in rad:
        rb.setdefault(int(row[0] // bucket) * bucket, []).append(row)

    def series(i, name, color, nr=False):
        pts = []
        for b, rows in sorted(rb.items()):
            v = [r[i] for r in rows if r[i] is not None and (not nr or r[4])]
            pts.append((b + bucket / 2, statistics.median(v) if v else None))
        return (name, color, pts, False)
    marks = [(st, e, 1.0, COL["radio_5g"]) for st, e, k, _ in s["radio_outs"] if k == "radio_5g"]
    marks += [(st - bucket / 4, st + bucket / 4, 1.0, COL[k]) for st, e, k, _ in s["radio_outs"]
              if k in INSTANT_KINDS]
    rsrp_chart = svg_line_chart([series(1, "4G signal strength (RSRP)", COL["lte"]),
                                 series(5, "5G signal strength (RSRP)", COL["nr"], True)],
                                t0, t1, "dBm", bars=marks, ymin=-125, ymax=-55)
    snr_chart = svg_line_chart([series(2, "4G quality (SNR)", COL["lte"]),
                                series(6, "5G quality (SNR)", COL["nr"], True)],
                               t0, t1, "dB", bars=marks, ymin=-5, ymax=35)
    last = rad[-1]
    rows = ""
    for label, i, kind, nr in (("4G strength (RSRP, dBm)", 1, "rsrp", False), ("4G quality (SNR, dB)", 2, "snr", False),
                               ("4G quality (RSRQ, dB)", 3, "rsrq", False), ("5G strength (RSRP, dBm)", 5, "rsrp", True),
                               ("5G quality (SNR, dB)", 6, "snr", True)):
        v = [r[i] for r in rad if r[i] is not None and (not nr or r[4])]
        if not v:
            continue
        med, worst = statistics.median(v), min(v)
        now_v = last[i] if (not nr or last[4]) else None
        rows += (f"<tr><td>{label}</td><td>{'–' if now_v is None else f'{now_v:.0f}'}</td>"
                 f"<td>{med:.0f} <span class='why'>{_rate(kind, med)}</span></td>"
                 f"<td>{worst:.0f} <span class='why'>{_rate(kind, worst)}</span></td></tr>")
    up5 = 100 * sum(1 for x in rad if x[4]) / len(rad)
    n = lambda k: sum(1 for o in s["radio_outs"] if o[2] == k)
    bands = ", ".join(sorted({f"4G band {x[7]}" for x in rad if x[7]} | {f"5G band n{x[8]}" for x in rad if x[8]}))
    legend = " ".join(f'<span><i style="background:{COL[k]}"></i>{html.escape(KIND_LABEL[k])}</span>'
                      for k in RADIO_KINDS)
    return f"""
<h2>Modem radio (4G / 5G signal)</h2>
<div class="panel"><div class="legend">{legend}</div>{rsrp_chart}{snr_chart}
<table><tr><th>Reading</th><th>Now</th><th>Median</th><th>Worst</th></tr>{rows}</table>
<p class="note">5G connected {up5:.1f}% of {len(rad):,} readings · {n('radio_5g')} 5G drops ·
{n('cell_change')} cell changes · {n('modem_reboot')} modem restarts{' · ' + bands if bands else ''}
{f" · {s['radio_err']:,} failed readings" if s['radio_err'] else ""}.<br>
Strength (RSRP): better than −80 excellent, −80 to −90 good, −90 to −100 fair. Quality (SNR): above 20
excellent, 13–20 good, 0–13 fair. This modem's 5G only works on top of a healthy 4G link, so a 4G quality
dip can take 5G down with it.</p></div>"""


def build_report(cfg, days, out_path, quiet=False):
    db = connect(cfg)
    t1 = time.time()
    t0 = t1 - days * 86400
    s = summarize(db, t0, t1)
    first = db.execute("SELECT MIN(ts) FROM rounds WHERE ts>=?", (t0,)).fetchone()[0]
    if first:
        t0 = max(t0, first - 600)

    span = t1 - t0
    want = span / 480
    bucket = next((b for b in (60, 300, 600, 900, 1800, 3600) if b >= want), 3600)

    # --- ping latency + loss
    rtt, loss = {}, {}
    for b, role, ok, r in db.execute(
            "SELECT CAST(ts/? AS INTEGER)*?, role, ok, rtt_ms FROM pings WHERE ts>=?",
            (bucket, bucket, t0)):
        key = "Router" if role == "gateway" else "Internet"
        rtt.setdefault(key, {}).setdefault(b, [])
        if ok and r is not None:
            rtt[key][b].append(r)
        if role == "internet":
            l = loss.setdefault(b, [0, 0])
            l[0] += 1
            l[1] += 0 if ok else 1
    lat_series = []
    for key, color in (("Internet", "#2f6fd6"), ("Router", "#7a7a7a")):
        if key in rtt:
            pts = [(b + bucket / 2, statistics.median(v) if v else None) for b, v in sorted(rtt[key].items())]
            lat_series.append((f"{key} ping (median, ms)", color, pts, False))
    loss_bars = [(b, b + bucket, min(1, lost / n), COL["internet"])
                 for b, (n, lost) in sorted(loss.items()) if lost]
    all_lat = sorted(v for k in rtt.values() for vs in k.values() for v in vs)
    lat_cap = all_lat[int(len(all_lat) * 0.99)] * 1.3 if all_lat else None

    # --- DNS lookup time + failures
    dms, dfail = {}, {}
    for b, path, ok, ms in db.execute(
            "SELECT CAST(d.ts/? AS INTEGER)*?, d.path, d.ok, d.ms FROM dns_checks d "
            "JOIN rounds r ON r.ts = d.ts WHERE d.ts>=? AND r.status='up'", (bucket, bucket, t0)):
        dms.setdefault(path, {}).setdefault(b, [])
        if ok and ms is not None:
            dms[path][b].append(ms)
    for b, st in db.execute(
            "SELECT CAST(ts/? AS INTEGER)*?, dns_status FROM rounds WHERE ts>=? AND status='up' "
            "AND dns_status IS NOT NULL", (bucket, bucket, t0)):
        f = dfail.setdefault(b, {"n": 0, "bad": 0, "kind": None})
        f["n"] += 1
        if st in ("dns_home", "dns_all"):
            f["bad"] += 1
            f["kind"] = "dns_all" if st == "dns_all" or f["kind"] == "dns_all" else "dns_home"
    dns_series = []
    for path in ("home", "public", "system"):
        if path in dms:
            pts = [(b + bucket / 2, statistics.median(v) if v else None) for b, v in sorted(dms[path].items())]
            dns_series.append((PATH_LABEL[path], PATH_COL[path], pts, False))
    dns_bars = [(b, b + bucket, min(1, f["bad"] / f["n"]), COL[f["kind"]])
                for b, f in sorted(dfail.items()) if f["bad"]]
    all_dms = sorted(v for p in dms.values() for vs in p.values() for v in vs)
    dns_cap = all_dms[int(len(all_dms) * 0.98)] * 1.3 if all_dms else None
    has_dns = bool(dms)

    okst = s["ok_tests"]
    qb = {}
    for ts_, ok_, mbps_ in s["quick"]:
        if ok_ == 1:
            qb.setdefault(int(ts_ // bucket) * bucket, []).append(mbps_)
    quick_pts = [(b + bucket / 2, statistics.median(v)) for b, v in sorted(qb.items())]
    speed_series = [
        ("Download Mbps", COL["down"], [(t[0], t[3]) for t in okst], True),
        ("Upload Mbps", COL["upload"], [(t[0], t[4]) for t in okst], True),
    ]
    if quick_pts:
        speed_series.append(("Quick check Mbps (small download)", COL["quick"], quick_pts, False))
    extra_tests = [t for t in okst if is_extra(t[11])]
    if extra_tests:
        speed_series.append(("Extra test (something looked wrong)", COL["extra"],
                             [(t[0], t[3]) for t in extra_tests], "only"))
    qv = [x[2] for x in s["quick"] if x[1] == 1]
    fail_bars = [(t[0] - 300, t[0] + 300, 1.0, COL["internet"]) for t in s["speedtests"] if t[2] == 0]

    up_pct = 100 * (1 - s["down"] / s["monitored"]) if s["monitored"] else 0
    longest = max((e - st for st, e, k, _ in s["outages"] if k in HOUSE_DOWN), default=0)
    dl = [t[3] for t in okst]
    ul = [t[4] for t in okst]
    loss_pct = 100 * s["ping_lost"] / s["ping_total"] if s["ping_total"] else 0
    n_router = sum(1 for o in s["conn_outs"] if o[2] == "router")
    n_dns_house = sum(1 for o in s["dns_outs"] if o[2] in ("dns_home", "dns_all"))
    n_dns_local = len(s["dns_outs"]) - n_dns_house
    home = s["dns"].get("home")
    home_fail = f"{100 * home['fail'] / home['n']:.2f}% of home DNS lookups failed" if home and home["n"] else "DNS not checked yet"

    cards = [
        ("Internet usable", f"{up_pct:.2f}%", f"of {fmt_dur(s['monitored'])} monitored"),
        ("Connection dropouts", str(len(s["conn_outs"])),
         f"{n_router} router-side, {len(s['conn_outs']) - n_router} ISP-side"),
        ("DNS failures", str(n_dns_house),
         home_fail + (f" · +{n_dns_local} on this PC only" if n_dns_local else "")),
        ("Total time unusable", fmt_dur(s["down"]), f"longest {fmt_dur(longest)}"),
        ("Packet loss", f"{loss_pct:.2f}%", f"{s['ping_lost']:,} of {s['ping_total']:,} pings"),
        ("Download", f"{statistics.mean(dl):.0f} Mbps" if dl else "–",
         (f"min {min(dl):.0f} · max {max(dl):.0f}" if dl else "no tests yet")
         + (f" · {len(extra_tests)} extra tests" if extra_tests else "")),
        ("Upload", f"{statistics.mean(ul):.0f} Mbps" if ul else "–",
         f"min {min(ul):.0f} · max {max(ul):.0f}" if ul else ""),
    ]
    if qv:
        n_slow = sum(1 for t in s["speedtests"] if (t[11] or "").startswith("quick check"))
        cards.append(("Quick checks", f"{statistics.median(qv):.0f} Mbps",
                      f"median of {len(qv):,} · {n_slow} confirmed slow"))
    cards_html = "".join(f'<div class="card"><div class="k">{k}</div><div class="v">{v}</div>'
                         f'<div class="s">{html.escape(sub)}</div></div>' for k, v, sub in cards)

    out_rows = "".join(
        f"<tr><td>{fmt_ts(st)}</td>"
        + ("<td>–</td><td>–</td>" if k in INSTANT_KINDS
           else f"<td>{fmt_ts(e, '%H:%M:%S')}</td><td>{fmt_dur(e - st)}</td>")
        + f"<td><span class='tag' style='background:{COL[k]}'>{html.escape(KIND_LABEL[k])}</span>"
        + (f"<div class='why'>{html.escape(det)}</div>" if det else "") + "</td></tr>"
        for st, e, k, det in reversed(s["outages"])) or "<tr><td colspan=4>Nothing recorded 🎉</td></tr>"
    st_rows = "".join(
        f"<tr><td>{fmt_ts(t[0])}<div class='why{' extra' if is_extra(t[11]) else ''}'>"
        f"{html.escape(t[11] or '')}</div></td>"
        + (f"<td>{t[3]:.1f}</td><td>{t[4]:.1f}</td><td>{(t[5] or 0):.0f}</td>"
           f"<td>{html.escape(t[8] or '')}</td>" if t[2] == 1
           else f"<td colspan=4 class='skip'>{html.escape(t[10] or '')}</td>" if t[2] == -1
           else f"<td colspan=4 class='bad'>FAILED – {html.escape(t[10] or '')}</td>")
        + "</tr>" for t in reversed(s["speedtests"][-200:])) or "<tr><td colspan=5>No speed tests yet</td></tr>"

    dns_rows = ""
    for path in ("home", "public", "system"):
        x = s["dns"].get(path)
        if x and x["n"]:
            med = f"{statistics.median(x['ms']):.0f} ms" if x["ms"] else "–"
            dns_rows += (f"<tr><td><i class='dot' style='background:{PATH_COL[path]}'></i>{PATH_LABEL[path]}</td>"
                         f"<td>{html.escape(', '.join(sorted(x['servers'])))}</td>"
                         f"<td>{x['n']:,}</td><td>{100 * x['fail'] / x['n']:.2f}%</td><td>{med}</td></tr>")
    dns_section = f"""
<h2>DNS (looking up website names)</h2>
<div class="panel">{svg_line_chart(dns_series, t0, t1, "ms", bars=dns_bars, ymax=dns_cap)}
<p class="note">Lines = median time to look up a name. Purple bars = share of checks where the home DNS failed
(dark purple = DNS failed everywhere). Only counted while the connection itself was up.</p>
<table><tr><th>Path</th><th>Server</th><th>Lookups</th><th>Failed</th><th>Median</th></tr>{dns_rows}</table>
<p class="note">If <b>home DNS</b> fails while public DNS works, the router (or ISP's DNS) is the weak point –
websites stop loading even though the line is up. Fix: set the router's DNS to 1.1.1.1 / 8.8.8.8.
Failures on <b>this PC's normal lookup</b> only affect this monitoring PC (e.g. Tailscale), not the family.</p>
</div>""" if has_dns else ""

    radio_section = build_radio_section(s, t0, t1, bucket)
    rad = s["radio"]
    if rad:
        up5 = 100 * sum(1 for x in rad if x[4]) / len(rad)
        snrs = [x[2] for x in rad if x[2] is not None]
        n_cells = sum(1 for o in s["radio_outs"] if o[2] == "cell_change")
        cards.insert(3, ("5G connected", f"{up5:.1f}%",
                         (f"4G quality median SNR {statistics.median(snrs):.0f} · " if snrs else "")
                         + f"{n_cells} cell changes"))
        cards_html = "".join(f'<div class="card"><div class="k">{k}</div><div class="v">{v}</div>'
                             f'<div class="s">{html.escape(sub)}</div></div>' for k, v, sub in cards)
    gen = dt.datetime.now().strftime("%A %d %B %Y, %H:%M")
    legend = " ".join(f'<span><i style="background:{COL[k]}"></i>{html.escape(lbl)}</span>'
                     for k, lbl in [("up", "Working")] + [(k, KIND_LABEL[k]) for k in CONN_KINDS + DNS_KINDS] +
                     [("none", "Not monitored (PC off / asleep)")])
    page = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Internet report – {gen}</title><style>
body{{font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#222;max-width:1000px;margin:24px auto;padding:0 16px;background:#fafafa}}
h1{{font-size:24px;margin:0}} h2{{font-size:17px;margin:28px 0 6px}} .sub{{color:#666;margin:2px 0 18px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}}
.card{{background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:12px 14px}}
.card .k{{color:#666;font-size:13px}} .card .v{{font-size:24px;font-weight:650;margin:2px 0}} .card .s{{color:#888;font-size:12px}}
.panel{{background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:12px 14px}}
.chart{{width:100%;height:auto;display:block}} .ax{{font-size:11px;fill:{COL['text']}}}
.legend{{font-size:12px;color:#555;margin-bottom:4px}} .legend span{{display:inline-block;margin:0 14px 3px 0}}
.legend i,.dot{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}}
table{{border-collapse:collapse;width:100%;font-size:13.5px}} .panel{{overflow-x:auto}} td,th{{text-align:left;padding:5px 8px;border-bottom:1px solid #eee}}
th{{color:#666;font-weight:600}} .bad{{color:#b52a2a;word-break:break-word}} .skip{{color:#888;font-style:italic}}
.why{{color:#888;font-size:12px}} .why.extra{{color:#c06d0c;font-weight:600}} .tag{{display:inline-block;padding:1px 7px;border-radius:9px;font-size:12px;color:#fff}}
.scroll{{max-height:420px;overflow:auto}} .note{{color:#666;font-size:13px}}
</style></head><body>
<h1>Internet connection report</h1>
<div class="sub">Last {days:g} days · generated {gen} · checks every {cfg.ping_interval:g}s, speed test every {cfg.speed_every / 60:g} min</div>
<div class="cards">{cards_html}</div>

<h2>When was the internet not working?</h2>
<div class="panel"><div class="legend">{legend}</div>
{svg_day_timeline(s['segs'], t0, t1)}
<p class="note">Hover (or tap) a coloured block to see exact times.</p></div>
{radio_section}
{dns_section}
<h2>Speed tests</h2>
<div class="panel">{svg_line_chart(speed_series, t0, t1, "Mbps", bars=fail_bars)}
<p class="note">Dots = full speed tests; orange dots = extra tests run because quick checks were slow twice in a row,
ping jumped or packets were being lost (the reason is shown in the log below). Grey line = quick checks (a small download every
{cfg.quick_every / 60:g} min, timed after its first 1 MB) – a single connection, so watch for dips rather
than the exact number. Red bars = speed test failed (the reason is in the speed test log below).</p></div>

<h2>Latency &amp; packet loss</h2>
<div class="panel">{svg_line_chart(lat_series, t0, t1, "ms", bars=loss_bars, ymax=lat_cap)}
<p class="note">Lines = median ping per {fmt_dur(bucket)}. Red bars = share of internet pings lost in that period (full height = 100%).</p></div>

<h2>Problem log (dropouts, DNS failures &amp; modem events)</h2>
<div class="panel scroll"><table><tr><th>Started</th><th>Ended</th><th>Length</th><th>What</th></tr>{out_rows}</table></div>

<h2>Speed test log</h2>
<div class="panel scroll"><table><tr><th>Time</th><th>Down Mbps</th><th>Up Mbps</th><th>Ping ms</th><th>Server</th></tr>{st_rows}</table></div>
<p class="note">CSV copies of these logs (outages.csv, speedtests.csv) are saved next to this report – handy to send to the ISP.</p>
</body></html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(page)

    d = os.path.dirname(os.path.abspath(out_path))
    with open(os.path.join(d, "outages.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["start", "end", "duration_seconds", "what", "detail"])
        for st, e, k, det in s["outages"]:
            w.writerow([fmt_ts(st, "%Y-%m-%d %H:%M:%S"), fmt_ts(e, "%Y-%m-%d %H:%M:%S"), round(e - st),
                        KIND_LABEL[k], det or ""])
    with open(os.path.join(d, "speedtests.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "method", "ok", "download_mbps", "upload_mbps", "ping_ms", "jitter_ms",
                    "packet_loss_pct", "server", "isp", "error", "why"])
        for t in s["speedtests"]:
            w.writerow([fmt_ts(t[0], "%Y-%m-%d %H:%M:%S"), t[1], t[2]]
                       + [round(v, 2) if isinstance(v, float) else v for v in t[3:]])
    if not quiet:
        print(f"Report written: {out_path}")


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Monitor internet dropouts and speed.")
    ap.add_argument("command", choices=["run", "status", "report", "speedtest"])
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--days", type=float, help="report: how many days to include")
    ap.add_argument("--out", help="report: output html path")
    a = ap.parse_args()
    cfg = Config(a.config)

    if a.command == "status":
        cmd_status(cfg)
    elif a.command == "report":
        out = a.out or os.path.join(cfg.data_dir, "report.html")
        build_report(cfg, a.days or cfg.report_days, out)
    elif a.command == "speedtest":
        print(f"Running speed test using: {pick_method(cfg)} ...")
        run_speedtest(cfg, connect(cfg), "manual")
    elif a.command == "run":
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: STOP.set())
        gw = cfg.gateway if cfg.gateway.lower() != "auto" else detect_gateway()
        log(f"netwatch starting. router={gw or 'NOT FOUND'} targets={', '.join(cfg.targets)} "
            f"speedtest={pick_method(cfg)} every {cfg.speed_every / 60:g} min; data in {cfg.data_dir}")
        if os.path.exists(cfg.local_path) and os.stat(cfg.local_path).st_mode & 0o077:
            log(f"WARNING: {cfg.local_path} can be read by other users. It may hold passwords - "
                f"run: chmod 600 {cfg.local_path}")
        if not shutil.which("ping"):
            log("ERROR: 'ping' command not found. Install it: sudo apt install iputils-ping")
            sys.exit(1)
        connect(cfg).close()  # create the database once, before the threads start
        th = threading.Thread(target=speed_loop, args=(cfg,), daemon=True)
        th.start()
        threading.Thread(target=watch_loop, args=(cfg,), daemon=True).start()
        modem_th = threading.Thread(target=modem_loop, args=(cfg,), daemon=True)
        modem_th.start()
        ping_loop(cfg)
        modem_th.join(15)  # lets it log out of the modem cleanly
        log("netwatch stopped.")


if __name__ == "__main__":
    main()
