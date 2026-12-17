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
import concurrent.futures as cf
import configparser
import csv
import datetime as dt
import html
import http.client
import json
import os
import re
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {
    "ping_interval_seconds": "5",
    "ping_timeout_seconds": "2",
    "internet_targets": "1.1.1.1, 8.8.8.8, 9.9.9.9",
    "gateway": "auto",
    "outage_after_failed_rounds": "2",
    "speedtest_interval_minutes": "30",
    "speedtest_method": "auto",
    "speedtest_server_id": "",
    "data_dir": "data",
    "keep_days": "180",
    "report_days": "7",
}

STOP = threading.Event()


def log(msg):
    print(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S}  {msg}", flush=True)


# --------------------------------------------------------------------------- config / db

class Config:
    def __init__(self, path):
        cp = configparser.ConfigParser()
        cp["netwatch"] = DEFAULTS
        if path and os.path.exists(path):
            cp.read(path)
        c = cp["netwatch"]
        self.ping_interval = max(1.0, c.getfloat("ping_interval_seconds"))
        self.ping_timeout = max(1.0, c.getfloat("ping_timeout_seconds"))
        self.targets = [t.strip() for t in c.get("internet_targets").split(",") if t.strip()]
        self.gateway = c.get("gateway").strip()
        self.outage_rounds = max(1, c.getint("outage_after_failed_rounds"))
        self.speed_every = max(0.0, c.getfloat("speedtest_interval_minutes")) * 60
        self.speed_method = c.get("speedtest_method").strip().lower()
        self.speed_server = c.get("speedtest_server_id").strip()
        d = c.get("data_dir").strip()
        self.data_dir = d if os.path.isabs(d) else os.path.join(HERE, d)
        self.keep_days = c.getint("keep_days")
        self.report_days = c.getfloat("report_days")
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "netwatch.sqlite")


SCHEMA = """
CREATE TABLE IF NOT EXISTS rounds (
    ts REAL, gateway TEXT, gateway_ok INTEGER, inet_ok INTEGER, inet_total INTEGER,
    status TEXT, interval REAL);
CREATE INDEX IF NOT EXISTS rounds_ts ON rounds(ts);
CREATE TABLE IF NOT EXISTS pings (ts REAL, target TEXT, role TEXT, ok INTEGER, rtt_ms REAL);
CREATE INDEX IF NOT EXISTS pings_ts ON pings(ts);
CREATE TABLE IF NOT EXISTS outages (id INTEGER PRIMARY KEY, start_ts REAL, end_ts REAL, kind TEXT);
CREATE INDEX IF NOT EXISTS outages_ts ON outages(start_ts);
CREATE TABLE IF NOT EXISTS speedtests (
    ts REAL, method TEXT, ok INTEGER, down_mbps REAL, up_mbps REAL, ping_ms REAL,
    jitter_ms REAL, loss_pct REAL, server TEXT, isp TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS speedtests_ts ON speedtests(ts);
"""


def connect(cfg):
    for attempt in range(10):
        try:
            db = sqlite3.connect(cfg.db_path, timeout=30)
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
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


def ping_loop(cfg):
    db = connect(cfg)
    # Close anything left open by a crash / power cut at the last round we saw.
    last = db.execute("SELECT MAX(ts) FROM rounds").fetchone()[0]
    db.execute("UPDATE outages SET end_ts=? WHERE end_ts IS NULL", (last or time.time(),))
    db.commit()

    pool = cf.ThreadPoolExecutor(max_workers=len(cfg.targets) + 2)
    gateway, gw_checked = None, 0.0
    streak, first_fail_ts, outage_id, outage_kind = 0, None, None, None
    prev_ts = None
    next_t = time.time()
    last_prune = 0.0

    def close_outage(end_ts):
        nonlocal outage_id, outage_kind
        if outage_id is not None:
            db.execute("UPDATE outages SET end_ts=? WHERE id=?", (end_ts, outage_id))
            row = db.execute("SELECT start_ts FROM outages WHERE id=?", (outage_id,)).fetchone()
            log(f"BACK ONLINE after {fmt_dur(end_ts - row[0])} ({outage_kind} outage)")
        outage_id, outage_kind = None, None

    while not STOP.is_set():
        ts = time.time()

        # Computer was asleep / monitor paused: don't let an outage span the gap.
        if prev_ts is not None and ts - prev_ts > cfg.ping_interval * 3:
            close_outage(prev_ts)
            streak, first_fail_ts = 0, None

        if cfg.gateway.lower() != "auto":
            gateway = cfg.gateway
        elif gateway is None or ts - gw_checked > 300:
            gateway, gw_checked = detect_gateway() or gateway, ts

        jobs = ([(gateway, "gateway")] if gateway else []) + [(t, "internet") for t in cfg.targets]
        results = list(pool.map(lambda j: ping(j[0], cfg.ping_timeout), jobs))

        gw_ok = None
        inet_ok = 0
        for (host, role), (ok, rtt) in zip(jobs, results):
            db.execute("INSERT INTO pings VALUES (?,?,?,?,?)", (ts, host, role, int(ok), rtt))
            if role == "gateway":
                gw_ok = ok
            elif ok:
                inet_ok += 1

        if inet_ok > 0:
            status = "up"
        elif gw_ok is False or gateway is None:
            status = "router"        # can't even reach the modem/router (or cable/PC issue)
        else:
            status = "internet"      # router fine, internet beyond it is down

        db.execute("INSERT INTO rounds VALUES (?,?,?,?,?,?,?)",
                   (ts, gateway, None if gw_ok is None else int(gw_ok), inet_ok,
                    len(cfg.targets), status, cfg.ping_interval))

        if status == "up":
            close_outage(ts)
            streak, first_fail_ts = 0, None
        else:
            streak += 1
            if streak == 1:
                first_fail_ts = ts
            if outage_id is None and streak >= cfg.outage_rounds:
                cur = db.execute("INSERT INTO outages (start_ts, end_ts, kind) VALUES (?,?,?)",
                                 (first_fail_ts, None, status))
                outage_id, outage_kind = cur.lastrowid, status
                log(f"OUTAGE started ({status}): "
                    + ("router/modem not answering" if status == "router"
                       else "router OK but no internet hosts answering"))
            elif outage_id is not None and status == "router" and outage_kind != "router":
                outage_kind = "router"
                db.execute("UPDATE outages SET kind='router' WHERE id=?", (outage_id,))
        db.commit()
        prev_ts = ts

        if ts - last_prune > 86400 and cfg.keep_days > 0:
            cutoff = ts - cfg.keep_days * 86400
            for t in ("pings", "rounds", "speedtests"):
                db.execute(f"DELETE FROM {t} WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM outages WHERE end_ts IS NOT NULL AND end_ts < ?", (cutoff,))
            db.commit()
            last_prune = ts

        next_t += cfg.ping_interval
        if next_t < time.time():
            next_t = time.time() + cfg.ping_interval
        STOP.wait(max(0.0, next_t - time.time()))

    close_outage(prev_ts or time.time())
    db.commit()
    pool.shutdown(wait=False)


# --------------------------------------------------------------------------- speed tests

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
    lines = [l for l in r.stdout.splitlines() if l.strip().startswith("{")]
    if r.returncode != 0 or not lines:
        raise RuntimeError((r.stderr or r.stdout).strip()[-300:] or "speedtest failed")
    j = json.loads(lines[-1])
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
        hint = " (rate-limited by Cloudflare - install Ookla's speedtest CLI, see README)" if resp.status == 429 else ""
        raise RuntimeError(f"Cloudflare {what} returned HTTP {resp.status}{hint}")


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


def run_speedtest(cfg, db):
    method = pick_method(cfg)
    fn = {"ookla": run_ookla, "speedtest-cli": run_speedtest_cli, "cloudflare": run_cloudflare}[method]
    ts = time.time()
    try:
        r = fn(cfg)
        db.execute("INSERT INTO speedtests VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                   (ts, method, 1, r["down_mbps"], r["up_mbps"], r["ping_ms"], r["jitter_ms"],
                    r["loss_pct"], r["server"], r["isp"], None))
        log(f"Speed test ({method}): {r['down_mbps']:.1f} down / {r['up_mbps']:.1f} up Mbps, "
            f"ping {r['ping_ms']:.0f} ms")
        res = (True, r, method)
    except Exception as e:
        err = f"{type(e).__name__}: {e}"[:400]
        db.execute("INSERT INTO speedtests (ts, method, ok, error) VALUES (?,?,0,?)",
                   (ts, method, err))
        log(f"Speed test FAILED ({method}): {err}")
        res = (False, err, method)
    db.commit()
    return res


def speed_loop(cfg):
    if cfg.speed_every <= 0:
        return
    db = connect(cfg)
    STOP.wait(60)  # let the ping loop settle first
    while not STOP.is_set():
        start = time.time()
        run_speedtest(cfg, db)
        try:
            build_report(cfg, cfg.report_days, os.path.join(cfg.data_dir, "report.html"), quiet=True)
        except Exception as e:
            log(f"report refresh failed: {e}")
        STOP.wait(max(30.0, cfg.speed_every - (time.time() - start)))


# --------------------------------------------------------------------------- helpers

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


def summarize(db, t0, t1):
    rounds = db.execute("SELECT ts, status, interval FROM rounds WHERE ts>=? AND ts<? ORDER BY ts",
                        (t0, t1)).fetchall()
    segs = segments_from_rounds(rounds)
    monitored = sum(e - s for s, e, _ in segs)
    down = sum(e - s for s, e, st in segs if st != "up")
    outs = db.execute(
        "SELECT start_ts, COALESCE(end_ts, ?), kind FROM outages "
        "WHERE start_ts<? AND COALESCE(end_ts, ?)>=? ORDER BY start_ts",
        (time.time(), t1, time.time(), t0)).fetchall()
    sts = db.execute("SELECT ts, method, ok, down_mbps, up_mbps, ping_ms, jitter_ms, loss_pct, "
                     "server, isp, error FROM speedtests WHERE ts>=? AND ts<? ORDER BY ts",
                     (t0, t1)).fetchall()
    okst = [s for s in sts if s[2]]
    pk = db.execute("SELECT COUNT(*), SUM(ok) FROM pings WHERE role='internet' AND ts>=? AND ts<?",
                    (t0, t1)).fetchone()
    return dict(rounds=rounds, segs=segs, monitored=monitored, down=down, outages=outs,
                speedtests=sts, ok_tests=okst,
                ping_total=pk[0] or 0, ping_lost=(pk[0] or 0) - (pk[1] or 0))


# --------------------------------------------------------------------------- status

def cmd_status(cfg):
    db = connect(cfg)
    now = time.time()
    last = db.execute("SELECT ts, status, gateway, inet_ok, inet_total FROM rounds "
                      "ORDER BY ts DESC LIMIT 1").fetchone()
    if not last:
        print("No data yet. Is the monitor running?  (sudo systemctl status netwatch)")
        return
    age = now - last[0]
    print(f"Last check: {fmt_ts(last[0])} ({fmt_dur(age)} ago)"
          + ("   <-- monitor looks STOPPED" if age > cfg.ping_interval * 6 else ""))
    print(f"  status: {last[1].upper()}   router {last[2]}   internet hosts answering {last[3]}/{last[4]}")
    open_o = db.execute("SELECT start_ts, kind FROM outages WHERE end_ts IS NULL").fetchone()
    if open_o:
        print(f"  ONGOING {open_o[1]} outage since {fmt_ts(open_o[0])} ({fmt_dur(now - open_o[0])})")
    for label, span in (("Last 24 hours", 86400), ("Last 7 days", 7 * 86400)):
        s = summarize(db, now - span, now)
        up = 100 * (1 - s["down"] / s["monitored"]) if s["monitored"] else 0
        print(f"\n{label}: monitored {fmt_dur(s['monitored'])}, internet up {up:.2f}%")
        print(f"  dropouts: {len(s['outages'])}, total down {fmt_dur(s['down'])}"
              + (f", longest {fmt_dur(max(e - st for st, e, _ in s['outages']))}" if s['outages'] else ""))
        if s["ok_tests"]:
            d = [t[3] for t in s["ok_tests"]]
            u = [t[4] for t in s["ok_tests"]]
            print(f"  speed tests: {len(s['ok_tests'])} ok, {len(s['speedtests']) - len(s['ok_tests'])} failed; "
                  f"download avg {statistics.mean(d):.1f} (min {min(d):.1f}) Mbps, "
                  f"upload avg {statistics.mean(u):.1f} (min {min(u):.1f}) Mbps")
    if open_o is None and s["outages"]:
        print("\nRecent dropouts:")
        for st, e, k in s["outages"][-8:]:
            print(f"  {fmt_ts(st)}  {fmt_dur(e - st):>9}  {k}")


# --------------------------------------------------------------------------- report

COL = {"up": "#2e9e5b", "internet": "#d64545", "router": "#e8902a", "none": "#e4e4e4",
       "down": "#2f6fd6", "upload": "#8a4fd1", "grid": "#e9e9e9", "text": "#444"}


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


def svg_line_chart(series, t0, t1, ylabel, height=240, bars=None, ymax=None):
    """series: [(name, color, [(ts, y)], dots)]; bars: [(ts_start, ts_end, frac0to1, color)]"""
    W, H, L, R, T, B = 960, height, 56, 12, 14, 28
    pw, ph = W - L - R, H - T - B
    ys = [y for _, _, pts, _ in series for _, y in pts if y is not None]
    top = ymax or (max(ys) * 1.1 if ys else 1)
    top = top if top > 0 else 1
    x = lambda t: L + (t - t0) / (t1 - t0) * pw
    y = lambda v: T + ph - v / top * ph
    o = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img">']
    for i in range(5):
        v = top * i / 4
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
            path.append(f"{pen}{x(t):.1f},{y(min(v, top)):.1f}")
            pen = "L"
        if path:
            o.append(f'<path d="{" ".join(path)}" fill="none" stroke="{color}" stroke-width="1.6"/>')
        if dots:
            for t, v in pts:
                if v is not None:
                    o.append(f'<circle cx="{x(t):.1f}" cy="{y(min(v, top)):.1f}" r="2.6" fill="{color}">'
                             f'<title>{fmt_ts(t)}: {v:.1f}</title></circle>')
    o.append("</svg>")
    leg = "".join(f'<span><i style="background:{c}"></i>{html.escape(n)}</span>' for n, c, _, _ in series)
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
            o.append(f'<rect x="{xa:.2f}" y="{yy}" width="{wb:.2f}" height="{RH - 5}" fill="{COL[st]}">'
                     f'<title>{st}: {fmt_ts(a, "%H:%M:%S")} – {fmt_ts(b, "%H:%M:%S")} ({fmt_dur(b - a)})'
                     f'</title></rect>')
        for h in range(3, 24, 3):
            xx = L + h / 24 * pw
            o.append(f'<line x1="{xx:.1f}" x2="{xx:.1f}" y1="{yy}" y2="{yy + RH - 5}" '
                     f'stroke="#fff" stroke-opacity="0.6"/>')
    o.append("</svg>")
    return "".join(o)


def build_report(cfg, days, out_path, quiet=False):
    db = connect(cfg)
    t1 = time.time()
    t0 = t1 - days * 86400
    s = summarize(db, t0, t1)
    first = db.execute("SELECT MIN(ts) FROM rounds WHERE ts>=?", (t0,)).fetchone()[0]
    if first:
        t0 = max(t0, first - 600)

    # latency + loss buckets
    span = t1 - t0
    want = span / 480
    bucket = next((b for b in (60, 300, 600, 900, 1800, 3600) if b >= want), 3600)
    rows = db.execute(
        "SELECT CAST(ts/? AS INTEGER)*? AS b, target, role, ok, rtt_ms FROM pings "
        "WHERE ts>=? ORDER BY ts", (bucket, bucket, t0)).fetchall()
    rtt, loss = {}, {}
    for b, target, role, ok, r in rows:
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

    okst = s["ok_tests"]
    speed_series = [
        ("Download Mbps", COL["down"], [(t[0], t[3]) for t in okst], True),
        ("Upload Mbps", COL["upload"], [(t[0], t[4]) for t in okst], True),
    ]
    fail_bars = [(t[0] - 300, t[0] + 300, 1.0, COL["internet"]) for t in s["speedtests"] if not t[2]]

    up_pct = 100 * (1 - s["down"] / s["monitored"]) if s["monitored"] else 0
    longest = max((e - st for st, e, _ in s["outages"]), default=0)
    dl = [t[3] for t in okst]
    ul = [t[4] for t in okst]
    loss_pct = 100 * s["ping_lost"] / s["ping_total"] if s["ping_total"] else 0
    n_router = sum(1 for o in s["outages"] if o[2] == "router")

    cards = [
        ("Internet available", f"{up_pct:.2f}%", f"of {fmt_dur(s['monitored'])} monitored"),
        ("Dropouts", str(len(s["outages"])),
         f"{n_router} router-side, {len(s['outages']) - n_router} ISP-side"),
        ("Total time down", fmt_dur(s["down"]), f"longest {fmt_dur(longest)}"),
        ("Packet loss", f"{loss_pct:.2f}%", f"{s['ping_lost']:,} of {s['ping_total']:,} pings"),
        ("Download", f"{statistics.mean(dl):.0f} Mbps" if dl else "–",
         f"min {min(dl):.0f} · max {max(dl):.0f}" if dl else "no tests yet"),
        ("Upload", f"{statistics.mean(ul):.0f} Mbps" if ul else "–",
         f"min {min(ul):.0f} · max {max(ul):.0f}" if ul else ""),
    ]
    cards_html = "".join(f'<div class="card"><div class="k">{k}</div><div class="v">{v}</div>'
                         f'<div class="s">{html.escape(sub)}</div></div>' for k, v, sub in cards)

    out_rows = "".join(
        f"<tr><td>{fmt_ts(st)}</td><td>{fmt_ts(e, '%H:%M:%S')}</td><td>{fmt_dur(e - st)}</td>"
        f"<td><span class='tag {k}'>{'Router / LAN' if k == 'router' else 'Internet (ISP side)'}</span></td></tr>"
        for st, e, k in reversed(s["outages"])) or "<tr><td colspan=4>No dropouts recorded 🎉</td></tr>"
    st_rows = "".join(
        f"<tr><td>{fmt_ts(t[0])}</td>"
        + (f"<td>{t[3]:.1f}</td><td>{t[4]:.1f}</td><td>{(t[5] or 0):.0f}</td>"
           f"<td>{html.escape(t[8] or '')}</td>" if t[2]
           else f"<td colspan=4 class='bad'>FAILED – {html.escape(t[10] or '')}</td>")
        + "</tr>" for t in reversed(s["speedtests"][-200:])) or "<tr><td colspan=5>No speed tests yet</td></tr>"

    gen = dt.datetime.now().strftime("%A %d %B %Y, %H:%M")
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
.legend{{font-size:12px;color:#555;margin-bottom:4px}} .legend span{{margin-right:14px}}
.legend i{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}}
table{{border-collapse:collapse;width:100%;font-size:13.5px}} td,th{{text-align:left;padding:5px 8px;border-bottom:1px solid #eee}}
th{{color:#666;font-weight:600}} .bad{{color:#b52a2a}} .tag{{padding:1px 7px;border-radius:9px;font-size:12px;color:#fff}}
.tag.internet{{background:{COL['internet']}}} .tag.router{{background:{COL['router']}}}
.scroll{{max-height:420px;overflow:auto}} .note{{color:#666;font-size:13px}}
</style></head><body>
<h1>Internet connection report</h1>
<div class="sub">Last {days:g} days · generated {gen} · checks every {cfg.ping_interval:g}s, speed test every {cfg.speed_every / 60:g} min</div>
<div class="cards">{cards_html}</div>

<h2>When was the internet down?</h2>
<div class="panel"><div class="legend">
<span><i style="background:{COL['up']}"></i>Working</span>
<span><i style="background:{COL['internet']}"></i>Internet down (router OK → ISP / line side)</span>
<span><i style="background:{COL['router']}"></i>Router/modem not answering</span>
<span><i style="background:{COL['none']}"></i>Not monitored (PC off / asleep)</span></div>
{svg_day_timeline(s['segs'], t0, t1)}
<p class="note">Hover a coloured block to see exact times.</p></div>

<h2>Speed tests</h2>
<div class="panel">{svg_line_chart(speed_series, t0, t1, "Mbps", bars=fail_bars)}
<p class="note">Red bars = speed test failed (no connection).</p></div>

<h2>Latency &amp; packet loss</h2>
<div class="panel">{svg_line_chart(lat_series, t0, t1, "ms", bars=[(a, b, f, c) for a, b, f, c in loss_bars], ymax=lat_cap)}
<p class="note">Lines = median ping per {fmt_dur(bucket)}. Red bars = share of internet pings lost in that period (full height = 100%).</p></div>

<h2>Dropout log</h2>
<div class="panel scroll"><table><tr><th>Started</th><th>Ended</th><th>Length</th><th>Where</th></tr>{out_rows}</table></div>

<h2>Speed test log</h2>
<div class="panel scroll"><table><tr><th>Time</th><th>Down Mbps</th><th>Up Mbps</th><th>Ping ms</th><th>Server</th></tr>{st_rows}</table></div>
<p class="note">CSV copies of these logs (outages.csv, speedtests.csv) are saved next to this report – handy to send to the ISP.</p>
</body></html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(page)

    d = os.path.dirname(os.path.abspath(out_path))
    with open(os.path.join(d, "outages.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["start", "end", "duration_seconds", "where"])
        for st, e, k in s["outages"]:
            w.writerow([fmt_ts(st, "%Y-%m-%d %H:%M:%S"), fmt_ts(e, "%Y-%m-%d %H:%M:%S"), round(e - st),
                        "router/LAN" if k == "router" else "internet/ISP"])
    with open(os.path.join(d, "speedtests.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "method", "ok", "download_mbps", "upload_mbps", "ping_ms", "jitter_ms",
                    "packet_loss_pct", "server", "isp", "error"])
        for t in s["speedtests"]:
            w.writerow([fmt_ts(t[0], "%Y-%m-%d %H:%M:%S"), t[1], t[2]]
                       + [round(v, 2) if isinstance(v, float) else v for v in t[3:]])
    if not quiet:
        print(f"Report written: {out_path}")


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Monitor internet dropouts and speed.")
    ap.add_argument("command", choices=["run", "status", "report", "speedtest"])
    ap.add_argument("--config", default=os.path.join(HERE, "config.ini"))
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
        run_speedtest(cfg, connect(cfg))
    elif a.command == "run":
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: STOP.set())
        gw = cfg.gateway if cfg.gateway.lower() != "auto" else detect_gateway()
        log(f"netwatch starting. router={gw or 'NOT FOUND'} targets={', '.join(cfg.targets)} "
            f"speedtest={pick_method(cfg)} every {cfg.speed_every / 60:g} min; data in {cfg.data_dir}")
        if not shutil.which("ping"):
            log("ERROR: 'ping' command not found. Install it: sudo apt install iputils-ping")
            sys.exit(1)
        connect(cfg).close()  # create the database once, before the threads start
        th = threading.Thread(target=speed_loop, args=(cfg,), daemon=True)
        th.start()
        ping_loop(cfg)
        log("netwatch stopped.")


if __name__ == "__main__":
    main()
