"""Router monitor for the ASUS RT-BE86U (or any gateway). Stdlib only.

Probes every few seconds, classifies failures, logs outages + router syslog,
serves a dashboard at http://127.0.0.1:8080
"""
import csv, datetime, ssl, statistics, json, os, re, socket, sqlite3, struct, subprocess, sys, threading, time
import http.client
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HERE, "router.db")
GATEWAY = os.environ.get("ROUTER_IP", "192.168.50.1")
INTERNET_PINGS = ["1.1.1.1", "8.8.8.8"]
PUBLIC_DNS = "1.1.1.1"
INTERVAL = 5
UI_PORT = int(os.environ.get("UI_PORT", "8080"))
SYSLOG_PORT = 514
NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
WAN_STALE_SECS = int(os.environ.get("WAN_STALE_SECS", "600"))   # lease is 900s, renews every ~450s; 600s = one missed renewal + margin
WAN_LEASE_SECS = 900
WAN_LATE_SECS = int(os.environ.get("WAN_LATE_SECS", "500"))     # normal renewals are 450-452s apart; 500s = the renewal was missed, ~6.5 min before the lease expires
PRIORITY = {"ROUTER_DOWN": 4, "ROUTER_HUNG": 3, "WAN_DOWN": 2, "DNS_FAIL": 1}

db_lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.executescript("""
CREATE TABLE IF NOT EXISTS samples(ts REAL, gw REAL, web REAL, dns REAL, net1 REAL, net2 REAL, pubdns REAL, state TEXT);
CREATE INDEX IF NOT EXISTS i_s ON samples(ts);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, start REAL, end REAL, kind TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS logs(ts REAL, src TEXT, msg TEXT);
CREATE INDEX IF NOT EXISTS i_l ON logs(ts);
CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, name TEXT, first_seen REAL, last_seen REAL);
""")
# Permanent incident archive: copies of the samples + router logs around every outage. NEVER pruned by the 30-day cleanup.
db.executescript("""
CREATE TABLE IF NOT EXISTS arch_events(event_id INTEGER PRIMARY KEY, start REAL, end REAL, kind TEXT, detail TEXT, archived_at REAL, final INTEGER);
CREATE TABLE IF NOT EXISTS arch_logs(event_id INTEGER, ts REAL, src TEXT, msg TEXT);
CREATE INDEX IF NOT EXISTS i_al ON arch_logs(event_id, ts);
CREATE TABLE IF NOT EXISTS arch_samples(event_id INTEGER, ts REAL, gw REAL, web REAL, dns REAL, net1 REAL, net2 REAL, pubdns REAL, state TEXT);
CREATE INDEX IF NOT EXISTS i_as ON arch_samples(event_id, ts);
""")
# Daily rollup for long-term trends. NEVER pruned.
db.executescript("""
CREATE TABLE IF NOT EXISTS daily_summary(day TEXT PRIMARY KEY, samples INTEGER, ok_pct REAL, states TEXT,
  gw_avg REAL, gw_p95 REAL, gw_max REAL, net_avg REAL, net_p95 REAL, net_max REAL, web_avg REAL, pubdns_avg REAL,
  outages INTEGER, outage_secs REAL, wan_renewals INTEGER, wan_ips TEXT, dns_max_msgs INTEGER, dhcp_naks INTEGER,
  wifi_assoc INTEGER, log_lines INTEGER, updated REAL, final INTEGER);
""")
# Network throughput read from the router (INTERNET interface counters; per device: see device_traffic) and each
# device's Wi-Fi link rate/signal (client list). Pruned after 30 days like samples.
db.executescript("""
CREATE TABLE IF NOT EXISTS traffic(ts REAL, down REAL, up REAL, wlan_down REAL);
CREATE INDEX IF NOT EXISTS i_t ON traffic(ts);
CREATE TABLE IF NOT EXISTS client_links(ts REAL, mac TEXT, wireless INTEGER, rate_in INTEGER, rate_out INTEGER, signal INTEGER);
CREATE INDEX IF NOT EXISTS i_cl ON client_links(ts);
""")
# Internet traffic per device per minute, from the Asus Traffic Analyzer's live counters (bytes; peaks are the busiest
# 10 s in Mbps). Only devices that used the internet in that minute get a row. Pruned after 30 days.
db.executescript("""
CREATE TABLE IF NOT EXISTS device_traffic(ts REAL, mac TEXT, down INTEGER, up INTEGER, peak_down REAL, peak_up REAL);
CREATE INDEX IF NOT EXISTS i_dt ON device_traffic(ts);
""")
try: db.execute("ALTER TABLE events ADD COLUMN dismissed INTEGER DEFAULT 0")   # soft-delete: hidden from the dashboard, kept for research
except sqlite3.OperationalError: pass
for _col in ("probe TEXT", "probe_ts REAL", "link TEXT", "rtt TEXT"):
    try: db.execute(f"ALTER TABLE devices ADD COLUMN {_col}")
    except sqlite3.OperationalError: pass
db.commit()

def q(sql, args=(), one=False):
    with db_lock:
        cur = db.execute(sql, args)
        rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows

def x(sql, args=()):
    with db_lock:
        cur = db.execute(sql, args)
        db.commit()
        return cur.lastrowid

# ---------- probes ----------
def ping(host, timeout_ms=1500):
    try:
        out = subprocess.run(["ping", "-n", "1", "-w", str(timeout_ms), host],
                             capture_output=True, text=True, creationflags=NOWIN,
                             timeout=timeout_ms / 1000 + 3).stdout
    except Exception:
        return None
    m = re.search(r"time[=<](\d+)\s*ms", out)
    if m and "TTL=" in out:
        return float(m.group(1)) if "<" not in m.group(0) else 0.5
    return None

def dns_query(server, name="example.com", timeout=2.0):
    tid = os.urandom(2)
    pkt = tid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for part in name.split("."):
        pkt += bytes([len(part)]) + part.encode()
    pkt += b"\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t = time.perf_counter()
    try:
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(512)
        ms = (time.perf_counter() - t) * 1000
        if data[:2] == tid and (data[3] & 0x0F) == 0 and struct.unpack(">H", data[6:8])[0] > 0:
            return ms
    except Exception:
        pass
    finally:
        s.close()
    return None

def http_get(host, path="/", timeout=3.0):
    t = time.perf_counter()
    try:
        c = http.client.HTTPConnection(host, 80, timeout=timeout)
        c.request("GET", path)
        r = c.getresponse(); r.read(2048); c.close()
        return (time.perf_counter() - t) * 1000 if r.status < 500 else None
    except Exception:
        return None

def router_info():
    try:
        if router_api is not None and router_api.has_password() and not router_api.login_blocked():
            return router_call(lambda r: r.info())      # shared session: a separate login would sign it out
    except Exception:
        pass
    try:
        c = http.client.HTTPConnection(GATEWAY, 80, timeout=4)
        c.request("GET", "/HNAP1/"); body = c.getresponse().read().decode("utf8", "replace"); c.close()
        g = lambda tag: (re.search(rf"<{tag}>([^<]*)</{tag}>", body) or [None, ""])[1]
        return {"vendor": g("VendorName"), "model": g("ModelName"), "firmware": g("FirmwareVersion"),
                "hardware": g("HardwareVersion"), "ip": GATEWAY}
    except Exception:
        return {"vendor": "?", "model": "unknown", "firmware": "?", "hardware": "?", "ip": GATEWAY}

def nic_state():
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
            "Get-NetAdapter | Where-Object {$_.Status -ne 'Disabled'} | ForEach-Object {$_.Name+': '+$_.Status+' '+$_.LinkSpeed}"],
            capture_output=True, text=True, timeout=10, creationflags=NOWIN).stdout.strip()
        return out.replace("\r", "").replace("\n", " | ")
    except Exception:
        return "unavailable"

def classify(s):
    if s["gw"] is None:
        return "ROUTER_DOWN"
    if s["web"] is None and s["dns"] is None:
        return "ROUTER_HUNG"
    if s["net1"] is None and s["net2"] is None:
        return "WAN_DOWN"
    if s["dns"] is None and s["pubdns"] is not None:
        return "DNS_FAIL"
    return "OK"

def wan_lease():
    """Is the WAN DHCP lease stuck? Needs router syslog; reports 'unknown' when that is silent."""
    now = time.time()
    ack = q("SELECT MAX(ts) FROM logs WHERE src=? AND ts<=? AND msg LIKE 'DHCP: Client receive ACK%'", (GATEWAY, now), one=True)[0]
    lastlog = q("SELECT MAX(ts) FROM logs WHERE src=? AND ts<=?", (GATEWAY, now), one=True)[0]
    age = (now - ack) if ack else None
    fresh = (lastlog is not None and now - lastlog <= 300) or now - traffic_state.get("lease_ts", 0) <= 120   # syslog or the router API
    watched = ack is not None and ack >= state.get("watch_since", now)   # monitor was running (PC awake) since that ACK, so a missing one is real
    if fresh and state["cur"] in ("WAN_DOWN", "DNS_FAIL") and age is not None and age > WAN_STALE_SECS:
        st = "stale"
    elif watched and WAN_LATE_SECS < age < 2 * WAN_LEASE_SECS:
        st = "late"             # a renewal was missed; internet usually still works until the lease runs out
    elif not fresh:
        st = "unknown"          # no recent router logs: cannot judge
    else:
        st = "ok"
    left = (WAN_LEASE_SECS - age) if age is not None else None
    return {"status": st, "ack_age": age, "last_ack": ack, "threshold": WAN_STALE_SECS,
            "late_threshold": WAN_LATE_SECS, "lease": WAN_LEASE_SECS, "secs_left": left}

# Phone push via ntfy (https://ntfy.sh): subscribe to the topic in ntfy_topic.txt in the ntfy app.
# Anyone who knows the topic name can read/post to it, so it is random and messages hold no addresses or account details.
NTFY_FILE = os.path.join(HERE, "ntfy_topic.txt")
NTFY_SERVER = os.environ.get("NTFY_SERVER", "https://ntfy.sh")
NTFY_RETRY_SECS = 1800          # internet may be down when an alert fires: keep retrying for 30 min

def ntfy_topic():
    t = os.environ.get("NTFY_TOPIC")
    if not t and os.path.exists(NTFY_FILE):
        t = open(NTFY_FILE, encoding="utf8").read().strip()
    return t or None

NTFY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def set_ntfy_topic(t):
    if t:
        with open(NTFY_FILE, "w", encoding="utf8") as f: f.write(t + "\n")
    elif os.path.exists(NTFY_FILE): os.remove(NTFY_FILE)

def push_now(title, msg):
    """Send one push immediately (no retry); raises on failure. Used by the settings test button."""
    import urllib.request
    topic = ntfy_topic()
    if not topic: raise RuntimeError("no ntfy topic set")
    req = urllib.request.Request(f"{NTFY_SERVER}/{topic}", data=msg.encode("utf8"), method="POST",
                                 headers={"Title": title, "Tags": "white_check_mark"})
    urllib.request.urlopen(req, timeout=10).read()

def push(title, msg, urgent=True):
    topic = ntfy_topic()
    if not topic: return
    def go():
        import urllib.request
        give_up = time.time() + NTFY_RETRY_SECS
        while True:
            try:
                req = urllib.request.Request(f"{NTFY_SERVER}/{topic}", data=msg.encode("utf8"), method="POST",
                    headers={"Title": title.encode("ascii", "replace").decode(), "Priority": "high" if urgent else "default",
                             "Tags": "warning" if urgent else "white_check_mark"})
                urllib.request.urlopen(req, timeout=10).read()
                return
            except Exception as e:
                if time.time() > give_up:
                    print("[ntfy] gave up:", e); return
                time.sleep(30)
    threading.Thread(target=go, daemon=True).start()

def alert(title, msg, beeps=3):
    """Windows balloon notification + beeps + phone push. Runs in a thread so it never blocks monitoring."""
    push(title, msg, urgent=beeps >= 3)
    def go():
        try:
            import winsound
            for _ in range(beeps): winsound.Beep(1000, 300); time.sleep(0.15)
        except Exception: pass
        try:
            esc = lambda t: t.replace("'", "''")
            ps = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
                  "$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;"
                  f"$n.ShowBalloonTip(15000,'{esc(title)}','{esc(msg)}',[System.Windows.Forms.ToolTipIcon]::Warning);Start-Sleep 16;$n.Dispose()")
            subprocess.run(["powershell", "-NoProfile", "-Command", ps], timeout=30, creationflags=NOWIN)
        except Exception: pass
    threading.Thread(target=go, daemon=True).start()

ARCH_BEFORE, ARCH_AFTER = 900, 600     # seconds of context kept before the outage starts / after it ends

def archive_event(eid):
    """Copy this outage's samples and router logs (plus context either side) into the permanent archive. Safe to repeat."""
    ev = q("SELECT start,end,kind,detail FROM events WHERE id=?", (eid,), one=True)
    if not ev: return
    start, end, kind, detail = ev
    now = time.time()
    lo, hi = start - ARCH_BEFORE, (end if end else now) + ARCH_AFTER
    with db_lock:
        for t in ("arch_logs", "arch_samples", "arch_events"):
            db.execute(f"DELETE FROM {t} WHERE event_id=?", (eid,))
        db.execute("INSERT INTO arch_logs SELECT ?,ts,src,msg FROM logs WHERE ts BETWEEN ? AND ?", (eid, lo, hi))
        db.execute("INSERT INTO arch_samples SELECT ?,ts,gw,web,dns,net1,net2,pubdns,state FROM samples WHERE ts BETWEEN ? AND ?", (eid, lo, hi))
        db.execute("INSERT INTO arch_events VALUES(?,?,?,?,?,?,?)",
                   (eid, start, end, kind, detail, now, 1 if end and now > end + ARCH_AFTER else 0))
        db.commit()

def archive_pending():
    """Archive new events, keep open/recent ones refreshed, finalise once the post-outage window has passed."""
    for (eid,) in q("SELECT e.id FROM events e LEFT JOIN arch_events a ON a.event_id=e.id WHERE a.event_id IS NULL OR a.final=0"):
        archive_event(eid)

def _pct(v, p):
    v = sorted(v)
    return round(v[min(len(v) - 1, int(len(v) * p))], 1) if v else None
_avg = lambda v: round(sum(v) / len(v), 1) if v else None

def summarize_day(day):
    """Roll one local calendar day (YYYY-MM-DD) of samples/logs/events into one permanent row."""
    d0 = datetime.datetime.strptime(day, "%Y-%m-%d"); lo = d0.timestamp()
    hi = (d0 + datetime.timedelta(days=1)).timestamp(); now = time.time()
    rows = q("SELECT gw,web,net1,pubdns,state FROM samples WHERE ts>=? AND ts<?", (lo, hi))
    if not rows: return
    st = {}
    for r in rows: st[r[4]] = st.get(r[4], 0) + 1
    gw = [r[0] for r in rows if r[0] is not None]; web = [r[1] for r in rows if r[1] is not None]
    net = [r[2] for r in rows if r[2] is not None]; pdns = [r[3] for r in rows if r[3] is not None]
    ev = q("SELECT start,end FROM events WHERE start<? AND COALESCE(end,?)>=? AND kind!='PLANNED_REBOOT'", (hi, now, lo))
    secs = sum(min(e or now, hi) - max(s0, lo) for s0, e in ev)
    L = lambda cond: q(f"SELECT COUNT(*) FROM logs WHERE ts>=? AND ts<? AND {cond}", (lo, hi), one=True)[0]
    ips = sorted({m.group(1) for (msg,) in q("SELECT msg FROM logs WHERE ts>=? AND ts<? AND msg LIKE 'DHCP: Client receive ACK%'", (lo, hi))
                  if (m := re.search(r"IP=([\d.]+)", msg))})
    x("INSERT OR REPLACE INTO daily_summary VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      (day, len(rows), round(100 * st.get("OK", 0) / len(rows), 3), json.dumps(st),
       _avg(gw), _pct(gw, .95), max(gw) if gw else None, _avg(net), _pct(net, .95), max(net) if net else None,
       _avg(web), _avg(pdns), len(ev), round(secs), L("msg LIKE 'DHCP: Client receive ACK%'"), json.dumps(ips),
       L("msg LIKE 'Maximum number of concurrent DNS%'"), L("msg LIKE '%sending NAK%'"),
       L("msg LIKE 'Got new client%'"), L("1=1"), now, 1 if now > hi + 3600 else 0))

def summarize_pending():
    """Backfill every day that has samples and is missing or not final, up to and including today."""
    first = q("SELECT MIN(ts) FROM samples", one=True)[0]
    if not first: return
    d = datetime.date.fromtimestamp(first); today = datetime.date.today()
    done = {r[0] for r in q("SELECT day FROM daily_summary WHERE final=1")}
    while d <= today:
        if d.isoformat() not in done: summarize_day(d.isoformat())
        d += datetime.timedelta(days=1)

state = {"cur": "STARTING", "last": None, "info": router_info(), "info_ts": time.time(), "watch_since": time.time()}

# ---------- automatic WAN lease fix (logs into the router on the LAN; password stored with DPAPI by router_api.py) ----------
if HERE not in sys.path: sys.path.insert(0, HERE)     # `python -I` (the scheduled task) leaves the script folder off sys.path
try:
    import router_api
except Exception as _e:
    router_api = None; print("[autofix] router_api unavailable:", _e)
SETTINGS_FILE = os.path.join(HERE, "settings.json")     # dashboard settings; overrides the AUTO_FIX env var once saved

def load_settings():
    try:
        with open(SETTINGS_FILE, encoding="utf8") as f: return json.load(f)
    except Exception: return {}

def save_settings(**kw):
    d = load_settings(); d.update(kw)
    with open(SETTINGS_FILE, "w", encoding="utf8") as f: json.dump(d, f, indent=2)

def view_since():
    """Settings "show_since": the dashboard hides events, logs and insights from before this time (e.g. the old router).
    Nothing is deleted: the data stays in the database and expires as usual."""
    v = load_settings().get("show_since")
    return float(v) if isinstance(v, (int, float)) else 0

def vs(t):
    return max(t, view_since())

def first_full_day():
    """First whole day after show_since, as YYYY-MM-DD: the long-term trend leaves out days that mix in older data."""
    v = view_since()
    if not v: return ""
    d = datetime.datetime.fromtimestamp(v)
    return (d.date() if d.time() == datetime.time(0) else d.date() + datetime.timedelta(days=1)).isoformat()

def auto_fix_on():
    v = load_settings().get("auto_fix")
    return (os.environ.get("AUTO_FIX", "1") == "1") if v is None else bool(v)
AUTO_FIX_COOLDOWN = 1200        # at most one attempt per 20 min
AUTO_REBOOT_GAP = 3600          # at most one automatic reboot per hour (no reboot loops)
autofix = {"busy": False, "last": 0, "result": None, "last_reboot": 0}

def auto_reboot_on():
    v = load_settings().get("auto_reboot")
    return True if v is None else bool(v)

def autofix_enabled():
    return auto_fix_on() and router_api is not None and router_api.has_password()

def reboot_allowed():
    return auto_reboot_on() and time.time() - autofix["last_reboot"] >= AUTO_REBOOT_GAP

def _mlog(msg):
    x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", msg)); print("[autofix]", msg)

def _ack_after(t, wait):
    """Wait up to `wait` s for a WAN DHCP ACK logged after time t."""
    end = time.time() + wait
    while time.time() < end:
        if q("SELECT 1 FROM logs WHERE src=? AND ts>? AND msg LIKE 'DHCP: Client receive ACK%' LIMIT 1", (GATEWAY, t), one=True):
            return True
        time.sleep(5)
    return False

def _reboot(tag):
    """Reboot the router and wait up to 5 min for it to get an ISP lease again."""
    t = time.time(); autofix["last_reboot"] = t
    _mlog(f"{tag} reboot sent: {router_api.session().reboot()}")
    return _ack_after(t, 300)

def start_autofix(reason, stuck=False):
    """Restart the router's WAN connection (fresh ISP lease, a few seconds offline) -> reboot (~2-3 min), stopping at the first that gets a lease.
    stuck=True (internet already down): if a WAN restart already ran inside the cooldown, go straight to a reboot."""
    now = time.time()
    if not autofix_enabled() or autofix["busy"]:
        return False
    reboot_only = False
    if now - autofix["last"] < AUTO_FIX_COOLDOWN:
        if not (stuck and reboot_allowed()): return False
        reboot_only = True
    autofix.update(busy=True, last=now, result="running")
    def fixed(how, msg):
        _mlog(f"AUTOFIX ok: {how}"); autofix["result"] = how.split()[0].rstrip(":")
        alert("Internet: fixed automatically", msg, beeps=1)
    def go():
        try:
            if not reboot_only:
                _mlog(f"AUTOFIX start ({reason}): restarting the router's WAN connection")
                t = time.time(); r = router_api.session()
                _mlog(f"AUTOFIX WAN restart sent: {r.renew()}")
                if _ack_after(t, 120):
                    return fixed("renewed by WAN restart", "The router missed its ISP renewal; the monitor restarted its internet connection and it got a fresh lease (a few seconds blip).")
                _mlog("AUTOFIX no new ISP lease 2 min after the WAN restart")
            else:
                _mlog(f"AUTOFIX start ({reason}): an earlier WAN restart did not hold; going straight to reboot")
            if not reboot_allowed():
                why = "auto-reboot is off" if not auto_reboot_on() else "already rebooted it in the last hour"
                _mlog(f"AUTOFIX failed: no lease, and not rebooting ({why})"); autofix["result"] = "failed"
                alert("Internet: auto-fix FAILED", "The monitor could not get a new ISP lease. Power-cycle the router (off 30s, on).")
                return
            _mlog("AUTOFIX rebooting the router (about 2-3 min without Wi-Fi or internet)")
            alert("Internet: rebooting router", "Restarting the WAN connection did not get an ISP lease, so the monitor is restarting the router (about 2-3 min).", beeps=1)
            if _reboot("AUTOFIX"):
                return fixed("rebooted: lease after router reboot", "The monitor rebooted the router and it got its ISP lease back.")
            _mlog("AUTOFIX failed: no lease 5 min after reboot"); autofix["result"] = "failed"
            alert("Internet: auto-fix FAILED", "The router was rebooted but still has no ISP lease. Power-cycle the router and the NBN box (off 30s, on).")
        except Exception as e:
            _mlog(f"AUTOFIX error: {e}"); autofix["result"] = "error"
            alert("Internet: auto-fix could not run", f"{e}. Router page (http://{GATEWAY}): restart the WAN connection or the router.")
        finally:
            autofix["busy"] = False
    threading.Thread(target=go, daemon=True).start()
    return True

# ---------- manual router actions (dashboard buttons; this PC only) ----------
manual = {"action": None, "last": 0, "result": None}
MANUAL_NAMES = {"renew": "Restart WAN", "reboot": "Reboot"}

def start_manual(action):
    """Run a router action from the dashboard. Shares the auto-fix busy flag so the two never overlap."""
    if router_api is None: return "router_api.py is missing"
    if not router_api.has_password(): return "Save the router password first."
    if autofix["busy"]: return "Another router action is already running."
    autofix["busy"] = True
    manual.update(action=action, last=time.time(), result="running")
    name = MANUAL_NAMES[action]
    def go():
        try:
            _mlog(f"MANUAL {name}: started from the dashboard")
            if action == "reboot":
                ok = _reboot("MANUAL")
            else:
                t = time.time(); r = router_api.session()
                _mlog(f"MANUAL WAN restart sent: {r.renew()}")
                ok = _ack_after(t, 120)
            if ok:
                _mlog(f"MANUAL {name} ok: ISP lease confirmed"); manual["result"] = "ok"
            else:
                _mlog(f"MANUAL {name}: no ISP lease confirmation in the router log"); manual["result"] = "noack"
        except Exception as e:
            _mlog(f"MANUAL {name} error: {e}"); manual["result"] = "error: " + str(e)[:150]
        finally:
            autofix["busy"] = False
    threading.Thread(target=go, daemon=True).start()
    return None

# ---------- planned reboots (router's own schedule, or the dashboard Reboot button): not counted as outages ----------
PLANNED_MAX_SECS = 600          # a planned reboot that leaves the router down longer than 10 min is still an outage
reboot_sched = {"ts": 0, "sched": None, "error": None}

def planned_ignore_on():
    v = load_settings().get("planned_reboot_ignore")
    return True if v is None else bool(v)

def router_reboot_schedule(force=False):
    """The router's own reboot schedule (Administration > System > Reboot Scheduler), read every 6 h:
    {"days": "daily" | [isoweekday, ...], "hour", "minute"} or None (off). nvram reboot_schedule = 7 day flags Sun..Sat + HHMM."""
    if not force and time.time() - reboot_sched["ts"] < 6 * 3600: return reboot_sched["sched"]
    reboot_sched["ts"] = time.time()
    if router_api is None or not router_api.has_password(): return reboot_sched["sched"]
    try:
        d = router_call(lambda r: r.nvram("reboot_schedule_enable", "reboot_schedule"))   # shared session
        v = d["reboot_schedule"] or ""
        if d["reboot_schedule_enable"] != "1" or not re.fullmatch(r"[01]{7}\d{4}", v) or "1" not in v[:7]: sched = None
        else:
            days = [7 if i == 0 else i for i in range(7) if v[i] == "1"]          # Sun=7 (isoweekday)
            sched = {"days": "daily" if len(days) == 7 else sorted(days), "hour": int(v[7:9]), "minute": int(v[9:11])}
        reboot_sched.update(sched=sched, error=None)
    except Exception as e:
        reboot_sched["error"] = str(e)[:150]
    return reboot_sched["sched"]

def sched_on(s, day):
    return s["days"] == "daily" or day.isoweekday() in (s["days"] if isinstance(s["days"], list) else [s["days"]])

def planned_reboot_reason(start, end):
    """Why the outage start..end was an expected reboot, or None. Only short outages qualify."""
    if not planned_ignore_on() or end is None or end - start > PLANNED_MAX_SECS: return None
    if q("SELECT 1 FROM logs WHERE src='monitor' AND msg LIKE 'MANUAL reboot sent%' AND ts BETWEEN ? AND ?", (start - 120, start + 15), one=True):
        return "Reboot button on the dashboard"
    s = router_reboot_schedule()
    if s:
        d = datetime.datetime.fromtimestamp(start)
        for back in (0, 1):     # the slot that started at or before the outage (handles a slot just before midnight)
            day = d.date() - datetime.timedelta(days=back)
            slot = datetime.datetime.combine(day, datetime.time(s["hour"], s["minute"])).timestamp()
            if sched_on(s, day) and slot - 60 <= start <= slot + 300:
                return "router's scheduled reboot (%s %02d:%02d)" % ("daily" if s["days"] == "daily" else "weekly", s["hour"], s["minute"])
    return None

def reboot_timeline(start, end):
    """What happened during a reboot, from the probes and router logs: when each thing went down and came back."""
    S = q("SELECT ts,gw,web,state FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts", (start - 15, (end or time.time()) + 30))
    first = lambda cond, after: next((s[0] for s in S if s[0] > after and cond(s)), None)
    down = first(lambda s: s[1] is None, start - 15)
    back = first(lambda s: s[1] is not None, down) if down else None
    web = first(lambda s: s[2] is not None, back) if back else None
    net = first(lambda s: s[3] == "OK", down or start)
    ACK = "msg LIKE 'DHCP: Client receive ACK%'"
    lease = q(f"SELECT ts,msg FROM logs WHERE src=? AND {ACK} AND ts>? AND ts<? ORDER BY ts LIMIT 1", (GATEWAY, start, (end or time.time()) + 300), one=True)
    prev = q(f"SELECT msg FROM logs WHERE src=? AND {ACK} AND ts<=? ORDER BY ts DESC LIMIT 1", (GATEWAY, start), one=True)
    ip = lambda m: (re.search(r"IP=([\d.]+)", m or "") or [None, None])[1]
    new_ip, old_ip = ip(lease[1]) if lease else None, ip(prev[0]) if prev else None
    first_log = q("SELECT MIN(ts) FROM logs WHERE src=? AND ts>?", (GATEWAY, back or down or start), one=True)[0] if (back or down) else None
    return {"router_unreachable": down, "router_back": back, "router_web_back": web, "router_logging": first_log,
            "isp_lease": lease[0] if lease else None, "wan_ip": new_ip, "wan_ip_before": old_ip,
            "ip_changed": bool(new_ip and old_ip and new_ip != old_ip), "internet_back": net,
            "total_secs": round(((net or end or time.time()) - start), 1)}

def mark_if_planned(eid):
    """Label a short outage at the scheduled time (or after the Reboot button) as a reboot and record its timeline.
    It stays in the event list but is not an outage: excluded from uptime, outage counts and suggestions."""
    row = q("SELECT start,end,detail FROM events WHERE id=?", (eid,), one=True)
    if not row: return
    why = planned_reboot_reason(row[0], row[1])
    if why:
        d = json.loads(row[2] or "{}"); d["planned"] = why; d["reboot"] = tl = reboot_timeline(row[0], row[1])
        x("UPDATE events SET kind='PLANNED_REBOOT', detail=? WHERE id=?", (json.dumps(d), eid))
        x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor",
          f"Planned reboot at {datetime.datetime.fromtimestamp(row[0]):%H:%M:%S} ({why}): internet back after {int(tl['total_secs'])}s"
          + (f", new WAN IP {tl['wan_ip']}" if tl["ip_changed"] else "")))

def monitor_loop():
    bad = good = 0
    open_id = None
    last_tick = None
    stale_on = False
    late_on = False
    next_arch = 0
    try:    # label recent past outages that were planned reboots (skips ones already labelled, even if restored by hand)
        for (eid,) in q("SELECT id FROM events WHERE end IS NOT NULL AND start>? AND kind!='PLANNED_REBOOT' AND COALESCE(dismissed,0)=0", (time.time() - 7 * 86400,)):
            mark_if_planned(eid)
        for eid, s0, e0, det in q("SELECT id,start,end,detail FROM events WHERE kind='PLANNED_REBOOT' AND end IS NOT NULL"):
            d = json.loads(det or "{}")
            if "reboot" not in d:       # labelled by the first version, which hid them as dismissed
                d["reboot"] = reboot_timeline(s0, e0)
                x("UPDATE events SET detail=?, dismissed=0 WHERE id=?", (json.dumps(d), eid))
    except Exception as e: print("[planned]", e)
    while True:
        t0 = time.time()
        if last_tick and t0 - last_tick > INTERVAL * 4:      # PC slept / monitor paused
            bad = good = 0
            state["watch_since"] = t0          # router logs during the gap were missed: don't treat that as a missed renewal
            x("INSERT INTO logs VALUES(?,?,?)", (t0, "monitor", f"Monitor gap of {int(t0-last_tick)}s (PC asleep or paused); not counted as outage"))
        last_tick = t0
        res = {}
        ths = []
        def run(k, f): res[k] = f()
        for k, f in [("gw", lambda: ping(GATEWAY)), ("web", lambda: http_get(GATEWAY)),
                     ("dns", lambda: dns_query(GATEWAY)), ("net1", lambda: ping(INTERNET_PINGS[0])),
                     ("net2", lambda: ping(INTERNET_PINGS[1])), ("pubdns", lambda: dns_query(PUBLIC_DNS))]:
            th = threading.Thread(target=run, args=(k, f)); th.start(); ths.append(th)
        for th in ths: th.join()
        st = classify(res)
        x("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?)",
          (t0, res["gw"], res["web"], res["dns"], res["net1"], res["net2"], res["pubdns"], st))
        state.update(cur=st, last=dict(res, ts=t0))
        if st != "OK":
            bad += 1; good = 0
            if open_id is None and bad >= 2:
                detail = {"probes": {k: (None if v is None else round(v, 1)) for k, v in res.items()}, "nic": nic_state()}
                open_id = x("INSERT INTO events(start,end,kind,detail) VALUES(?,?,?,?)",
                            (t0 - INTERVAL, None, st, json.dumps(detail)))
            elif open_id is not None:
                row = q("SELECT kind FROM events WHERE id=?", (open_id,), one=True)
                if PRIORITY.get(st, 0) > PRIORITY.get(row[0], 0):
                    x("UPDATE events SET kind=? WHERE id=?", (st, open_id))
        else:
            good += 1; bad = 0
            if open_id is not None and good >= 2:
                x("UPDATE events SET end=? WHERE id=?", (t0 - INTERVAL, open_id))
                try: mark_if_planned(open_id)
                except Exception as e: print("[planned]", e)
                try: attach_traffic(open_id)
                except Exception as e: print("[traffic]", e)
                open_id = None
        try:
            wl = wan_lease()
            if wl["status"] == "late" and not late_on and not stale_on:
                late_on = True
                left = max(0, int(wl["secs_left"] // 60))
                x("INSERT INTO logs VALUES(?,?,?)", (t0, "monitor",
                  f"WAN_RENEWAL_MISSED: no ISP lease renewal for {int(wl['ack_age'])}s (normal 450s); lease expires in ~{left} min; internet {'still up' if st == 'OK' else st}"))
                if start_autofix("missed renewal"):
                    alert("Internet: missed ISP renewal", f"Lease runs out in ~{left} min. Fixing it automatically; you will get another message with the result.", beeps=1)
                else:
                    alert("Internet will drop in ~%d min" % left,
                          "Router missed its ISP renewal. Now: use Restart WAN in the dashboard Settings (a few seconds offline). "
                          "If it is not back 2 min later, power-cycle the router.")
            elif late_on and wl["status"] not in ("late", "stale"):
                late_on = False
                ok = wl["status"] == "ok" and wl["ack_age"] is not None and wl["ack_age"] < WAN_LATE_SECS
                x("INSERT INTO logs VALUES(?,?,?)", (t0, "monitor",
                  "WAN_RENEWAL_MISSED cleared: lease renewed" if ok else f"WAN_RENEWAL_MISSED cleared ({wl['status']})"))
                if ok and st == "OK" and not stale_on and not autofix["busy"] and time.time() - autofix["last"] > 300:   # autofix reports its own result
                    alert("Internet lease renewed", "The router got its ISP lease back. No action needed.", beeps=1)
            if wl["status"] == "stale" and not stale_on:
                stale_on = True
                mins = int(wl["ack_age"] // 60)
                x("INSERT INTO logs VALUES(?,?,?)", (t0, "monitor", f"WAN_LEASE_STALE: internet down, router up, no WAN DHCP renewal for {mins} min"))
                if open_id is not None:
                    row = q("SELECT detail FROM events WHERE id=?", (open_id,), one=True)
                    d = json.loads(row[0] or "{}"); d["wan_lease_stale_at"] = t0
                    x("UPDATE events SET detail=? WHERE id=?", (json.dumps(d), open_id))
                if start_autofix("WAN link stuck", stuck=True):
                    alert("Internet: WAN link stuck", f"No ISP renewal for {mins} min. Trying release/renew automatically; another message will follow.", beeps=1)
                else:
                  alert("Internet: WAN link stuck",
                      f"Router is up but its ISP lease hasn't renewed for {mins} min. Use Restart WAN in the dashboard Settings. If not back in 2 min, reboot or power-cycle the router.")
            elif stale_on and wl["status"] != "stale":
                stale_on = False
                if st == "OK":
                    x("INSERT INTO logs VALUES(?,?,?)", (t0, "monitor", "WAN_LEASE_STALE cleared: internet is back"))
                    alert("Internet restored", "WAN link is working again.", beeps=1)
        except Exception as e:
            print("[wan_lease]", e)
        if t0 >= next_arch:
            next_arch = t0 + 60
            try: archive_pending()
            except Exception as e: print("[archive]", e)
        if int(t0) % 3600 < INTERVAL:
            try: archive_pending(); summarize_pending()     # archive + roll up before cleanup so nothing is lost
            except Exception as e: print("[archive]", e)
            x("DELETE FROM samples WHERE ts<?", (t0 - 30 * 86400,))
            x("DELETE FROM logs WHERE ts<?", (t0 - 30 * 86400,))
            x("DELETE FROM traffic WHERE ts<?", (t0 - 30 * 86400,))
            x("DELETE FROM client_links WHERE ts<?", (t0 - 30 * 86400,))
            x("DELETE FROM device_traffic WHERE ts<?", (t0 - 30 * 86400,))
            state["info"] = router_info()
        time.sleep(max(0.1, INTERVAL - (time.time() - t0)))

# ---------- network throughput, Wi-Fi link per device and WAN lease (router API) ----------
# "down"/"up" = the router's INTERNET interface (bytes from / to the ISP). "wl" = bytes sent to Wi-Fi devices (both bands).
# The counters are 32-bit and wrap at 4 GiB (about 70 s at 500 Mbps), so they are read every 10 s.
# Lease: nvram wan0_expires is the router uptime when the lease runs out; each renewal moves it. That is logged as
# "DHCP: Client receive ACK ... (router API)" so the lease checks and auto-fix work without router syslog.
TRAFFIC_INTERVAL = 10
CLIENTS_INTERVAL = 60
BUSY_FRACTION = 0.8             # an event is "network busy" when traffic averaged >= 80% of the reference capacity
traffic_state = {"error": None, "ok_ts": 0, "clients": {}, "clients_ts": 0, "lease_ts": 0, "lease": None}
WRAP = 1 << 32

def _delta(a, b, dt):
    d = b - a
    if d < 0 and a < WRAP: d += WRAP                                   # 32-bit counter wrapped
    return d if 0 <= d <= dt * 2.5e9 / 8 else None                     # more than 2.5 Gbps = a reset, not traffic

def _signal_pct(rssi):
    return None if rssi is None or rssi >= 0 else max(0, min(100, 2 * (rssi + 100)))

def _client_links(r, now):
    rows, cl = [], {}
    for mac, c in r.clients().items():
        if not c["online"] or not RE_MAC.fullmatch(mac): continue
        d = {"wireless": c["wireless"] > 0, "rate_in": c["rate_rx"], "rate_out": c["rate_tx"], "signal": _signal_pct(c["rssi"]),
             "rssi": c["rssi"], "router_name": c["name"], "ip": c.get("ip")}
        cl[mac] = d; rows.append((now, mac, int(d["wireless"]), d["rate_in"], d["rate_out"], d["signal"]))
    with db_lock:
        db.executemany("INSERT INTO client_links VALUES(?,?,?,?,?,?)", rows); db.commit()
    traffic_state.update(clients=cl, clients_ts=now)

def _lease_check(r, now):
    w = r.wan_state()
    prev = traffic_state.get("lease")
    if w["state"] != 2 or w["ip"] in (None, "0.0.0.0") or not (w["lease"] and w["expires"] and w["uptime"]):
        traffic_state.update(lease_ts=now, lease=w); return
    acked = now - (w["uptime"] - (w["expires"] - w["lease"]))           # wall time of the last ISP ACK
    if prev and prev.get("acked") and abs(acked - prev["acked"]) <= 5 and prev.get("ip") == w["ip"]:
        acked = prev["acked"]
    elif prev is not None or not q("SELECT 1 FROM logs WHERE src=? AND ts BETWEEN ? AND ? AND msg LIKE 'DHCP: Client receive ACK%'", (GATEWAY, acked - 5, acked + 5), one=True):
        x("INSERT INTO logs VALUES(?,?,?)", (acked, GATEWAY, f"DHCP: Client receive ACK from server {w['gateway']}, IP={w['ip']}, lease {w['lease']}s (router API)"))
    w["acked"] = acked
    traffic_state.update(lease_ts=now, lease=w)

# Per-device internet traffic. The live counters are sums over each device's open connections, so a counter that
# drops (a connection closed) is taken as a fresh start; bytes a closing connection moved since the last reading are lost.
dev_state = {"prev": None, "acc": {}, "minute": None, "rates": {}, "rates_ts": 0, "error": None, "viewed": time.time()}
DEVICE_VIEW_TIMEOUT = 150   # no dashboard asked for per-device traffic this long = the page was closed: switch collection off
                            # (an open dashboard asks every 5 s; a background browser tab can slow to once a minute)

def _device_traffic(r, now):
    cur = r.device_counters()
    prev = dev_state["prev"]; dev_state["prev"] = (now, cur)
    if not prev or not 0 < now - prev[0] < 6 * TRAFFIC_INTERVAL: return
    dt, pc, rates = now - prev[0], prev[1], {}
    minute = int(now // 60) * 60
    if dev_state["minute"] is not None and minute != dev_state["minute"]: _flush_device_minute()
    dev_state["minute"] = minute
    for mac, (u, d) in cur.items():
        pu, pd = pc.get(mac, (0, 0))
        du = u - pu if u >= pu else u; dd = d - pd if d >= pd else d          # dropped = connections closed, count from 0
        if du > dt * 2.5e9 / 8 or dd > dt * 2.5e9 / 8: continue              # more than 2.5 Gbps: not real
        if not (du or dd): continue
        mb_d, mb_u = round(dd * 8 / dt / 1e6, 3), round(du * 8 / dt / 1e6, 3)
        rates[mac] = (mb_d, mb_u)
        a = dev_state["acc"].setdefault(mac, [0, 0, 0.0, 0.0])
        a[0] += dd; a[1] += du; a[2] = max(a[2], mb_d); a[3] = max(a[3], mb_u)
    dev_state.update(rates=rates, rates_ts=now, error=None)

def device_traffic_on():
    return load_settings().get("device_traffic") is True       # off unless switched on in the dashboard

def stop_device_traffic():
    _flush_device_minute()
    dev_state.update(prev=None, minute=None, rates={}, rates_ts=0, error=None)

def _flush_device_minute():
    acc, m = dev_state["acc"], dev_state["minute"]
    dev_state["acc"] = {}
    rows = [(m, mac, a[0], a[1], a[2], a[3]) for mac, a in acc.items() if a[0] or a[1]]
    if rows:
        with db_lock:
            db.executemany("INSERT INTO device_traffic VALUES(?,?,?,?,?,?)", rows); db.commit()

router_sess = {"r": None}
router_lock = threading.Lock()

def router_call(fn):
    """Run fn(router) on the monitor's shared router session (one login, reused; logs in again once if it expired).
    The Asus keeps one session per PC: a second login from here signs the first one out."""
    with router_lock:
        if router_api is None or not router_api.has_password(): raise RuntimeError("router login not saved")
        b = router_api.login_blocked()
        if b: raise RuntimeError(f"automatic router login paused: {b}. Save the router login again in Settings.")
        if router_sess["r"] is None: router_sess["r"] = router_api.session()
        try: return fn(router_sess["r"])
        except router_api.RouterError as e:
            if "expired" not in str(e): raise
            router_sess["r"] = router_api.session(); return fn(router_sess["r"])

def traffic_loop():
    prev, next_cl = None, 0
    while True:
        t0 = time.time(); wait = TRAFFIC_INTERVAL
        try:
            nd = router_call(lambda r: r.netdev())
            inet = nd.get("INTERNET")
            if not inet: raise RuntimeError("no INTERNET counters in reply")
            if prev:
                dt = t0 - prev[0]; pn = prev[1]
                d_down, d_up = _delta(pn["INTERNET"][0], inet[0], dt), _delta(pn["INTERNET"][1], inet[1], dt)
                parts = [_delta(pn[k][1], nd[k][1], dt) for k in nd if k.startswith("WIRELESS") and k in pn]
                d_wl = sum(parts) if parts and None not in parts else None
                if 0 < dt < 6 * TRAFFIC_INTERVAL and d_up is not None and d_down is not None:
                    mb = lambda v: round(v * 8 / dt / 1e6, 3)
                    x("INSERT INTO traffic VALUES(?,?,?,?)", (t0, mb(d_down), mb(d_up), mb(d_wl) if d_wl is not None else None))
            prev = (t0, nd)
            if device_traffic_on():
                try: router_call(lambda r: _device_traffic(r, t0))
                except Exception as e:
                    dev_state.update(prev=None, error=f"{e.__class__.__name__}: {e}"[:200])
            elif dev_state["prev"] is not None or dev_state["acc"]: stop_device_traffic()
            if device_traffic_on() and t0 - dev_state["viewed"] > DEVICE_VIEW_TIMEOUT:
                save_settings(device_traffic=False); stop_device_traffic()
                x("INSERT INTO logs VALUES(?,?,?)", (t0, "monitor", "Settings: per-device traffic collection turned off automatically (dashboard closed)"))
            router_call(lambda r: _lease_check(r, t0))
            if t0 >= next_cl:
                next_cl = t0 + CLIENTS_INTERVAL
                router_call(lambda r: _client_links(r, t0))
            traffic_state.update(error=None, ok_ts=t0)
        except Exception as e:
            router_sess["r"], prev = None, None; wait = 30          # router down or busy: back off, don't add to its load
            dev_state["prev"] = None
            traffic_state["error"] = f"{e.__class__.__name__}: {e}"[:200]
        time.sleep(max(1, wait - (time.time() - t0)))

def plan_speeds():
    s = load_settings(); f = lambda v: float(v) if isinstance(v, (int, float)) and v > 0 else None
    return {"down": f(s.get("plan_down_mbps")), "up": f(s.get("plan_up_mbps"))}

def traffic_reference():
    """Capacity used to judge "busy": the internet plan speed if set in Settings, else the 99th percentile of the
    last 7 days of 10-second readings (needs at least an hour of data)."""
    p = plan_speeds()
    rows = q("SELECT down,up FROM traffic WHERE ts>?", (time.time() - 7 * 86400,))
    obs = {"down": _pct([r[0] for r in rows], .99), "up": _pct([r[1] for r in rows], .99)} if len(rows) >= 360 else {"down": None, "up": None}
    return {k: {"mbps": p[k] or obs[k], "source": "plan" if p[k] else ("observed" if obs[k] else None)} for k in ("down", "up")}

def traffic_window(lo, hi):
    rows = q("SELECT down,up FROM traffic WHERE ts BETWEEN ? AND ?", (lo, hi))
    if not rows: return None
    dn, up = [r[0] for r in rows], [r[1] for r in rows]
    ref = traffic_reference()
    frac = lambda v, k: round(v / ref[k]["mbps"], 2) if ref[k]["mbps"] else None
    out = {"down_avg": _avg(dn), "down_max": max(dn), "up_avg": _avg(up), "up_max": max(up), "readings": len(rows),
           "ref_down": ref["down"]["mbps"], "ref_up": ref["up"]["mbps"], "ref_source": ref["down"]["source"] or ref["up"]["source"]}
    out["down_frac"], out["up_frac"] = frac(out["down_avg"], "down"), frac(out["up_avg"], "up")
    out["busy"] = any(f is not None and f >= BUSY_FRACTION for f in (out["down_frac"], out["up_frac"]))
    return out

def wifi_snapshot(t):
    """Wi-Fi devices the router listed at the reading nearest t (within 2 min), with names, fastest link first."""
    near = q("SELECT ts FROM client_links WHERE ts BETWEEN ? AND ? ORDER BY ABS(ts-?) LIMIT 1", (t - 120, t + 120, t), one=True)
    if not near: return None
    names = {m: (n or h) for m, n, h in q("SELECT mac,name,hostname FROM devices")}
    rows = q("SELECT mac,rate_in,rate_out,signal FROM client_links WHERE ts=? AND wireless=1", (near[0],))
    out = [{"mac": m, "name": names.get(m), "rate": max(a or 0, b or 0), "signal": s} for m, a, b, s in rows]
    return sorted(out, key=lambda d: -d["rate"])

def attach_traffic(eid):
    """Store throughput during the event (plus 1 min before it) and the Wi-Fi device list in the event detail."""
    row = q("SELECT start,end,detail FROM events WHERE id=?", (eid,), one=True)
    if not row or row[1] is None: return
    tw = traffic_window(row[0] - 60, row[1])
    wf = wifi_snapshot(row[0])
    if tw:
        _flush_device_minute()          # the minute in progress
        tw["top_devices"] = [{k: v for k, v in dv.items() if k != "vendor"} for dv in device_usage(row[0] - 60, row[1] + 60, 5)]
    if not tw and not wf: return
    d = json.loads(row[2] or "{}")
    if tw: d["traffic"] = tw
    if wf is not None: d["wifi_devices"] = wf
    x("UPDATE events SET detail=? WHERE id=?", (json.dumps(d), eid))
    if tw and tw["busy"]:
        x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor",
          f"NETWORK_BUSY during {datetime.datetime.fromtimestamp(row[0]):%H:%M:%S} event: avg {tw['down_avg']} Mbps down / {tw['up_avg']} up "
          f"(reference {tw['ref_down']}/{tw['ref_up']} Mbps, {tw['ref_source']})"
          + (f"; top device {tw['top_devices'][0]['name'] or tw['top_devices'][0]['mac']} "
             f"({round((tw['top_devices'][0]['down'] + tw['top_devices'][0]['up']) / 1e6, 1)} MB)" if tw.get("top_devices") else "")))

def traffic_series(hours):
    since = vs(time.time() - hours * 3600)
    b = max(10, int(hours * 3600 / 1500))       # ~1500 points: bucket average plus the peak within it
    rows = q("SELECT CAST(ts/? AS INT)*?,AVG(down),AVG(up),MAX(down),MAX(up) FROM traffic WHERE ts>? GROUP BY 1 ORDER BY 1", (b, b, since))
    return [[r[0], round(r[1], 2), round(r[2], 2), round(r[3], 2), round(r[4], 2)] for r in rows]

def device_names():
    """mac -> best known name: your name for it, its hostname, or the name the router's client list shows."""
    out = {m: n for m, n in ((m, c.get("router_name")) for m, c in traffic_state["clients"].items()) if n}
    for m, n, h in q("SELECT mac,name,hostname FROM devices"):
        if n or h: out[m] = n or h
    return out

def device_usage(lo, hi, limit=None):
    """Internet use per device between lo and hi, most first: bytes down/up, busiest 10 s (Mbps), minutes active."""
    rows = q("SELECT mac,SUM(down),SUM(up),MAX(peak_down),MAX(peak_up),COUNT(*) FROM device_traffic WHERE ts>=? AND ts<? GROUP BY mac ORDER BY SUM(down)+SUM(up) DESC",
             (int(lo // 60) * 60, hi))
    names = device_names()
    ips = {m: c.get("ip") for m, c in traffic_state["clients"].items() if c.get("ip")}     # router's client list
    for m, ip in q("SELECT mac,ip FROM devices"):
        if ip: ips.setdefault(m, ip)
    out = [{"mac": m, "name": names.get(m), "ip": ips.get(m), "vendor": vendor_of(m), "down": d, "up": u, "peak_down": pd, "peak_up": pu, "minutes": n}
           for m, d, u, pd, pu, n in rows]
    return out[:limit] if limit else out

def device_traffic_now():
    """Per-device Mbps from the last 10-second reading (empty when it is older than 30 s)."""
    if time.time() - dev_state["rates_ts"] > 30: return {}
    return {m: {"down": d, "up": u} for m, (d, u) in dev_state["rates"].items()}

# ---------- vendor lookup (IEEE OUI list) + probe ----------
OUI_FILE = os.path.join(HERE, "oui", "oui.csv")
OUI = {}
def load_oui():
    try:
        with open(OUI_FILE, newline="", encoding="utf8", errors="replace") as f:
            for row in csv.reader(f):
                if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6,9}", row[1] or ""):
                    OUI[row[1].upper()] = re.sub(r"\s+", " ", row[2]).strip()[:60]
    except OSError:
        pass

def vendor_of(mac):
    if mac == "this-pc" or int(mac[1], 16) & 2:      # random (locally administered) addresses carry no maker
        return None
    h = mac.replace(":", "").upper()
    for n in (9, 7, 6):
        if h[:n] in OUI: return OUI[h[:n]]
    return None

PROBE_PORTS = {80: "web", 443: "web (https)", 8080: "web (alt)", 8443: "web (https alt)", 8008: "Google Cast", 8009: "Google Cast",
               554: "camera stream (RTSP)", 631: "printer (IPP)", 9100: "printer (raw)", 5000: "NAS / AirPlay", 7000: "AirPlay",
               62078: "iPhone/iPad sync", 1900: "UPnP", 49152: "UPnP", 445: "Windows file sharing", 22: "SSH", 23: "Telnet", 3389: "Remote Desktop"}

def _fingerprint_web(ip, port, tls):
    # Reads only the front page (no login, nothing sent). Certificate checks are off because LAN devices use self-signed ones.
    try:
        c = (http.client.HTTPSConnection(ip, port, timeout=3, context=ssl._create_unverified_context()) if tls
             else http.client.HTTPConnection(ip, port, timeout=3))
        c.request("GET", "/", headers={"Connection": "close"}); r = c.getresponse()
        body = r.read(4000).decode("utf8", "replace"); c.close()
        t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        return {"port": port, "status": r.status, "server": (r.getheader("Server") or "")[:50], "title": re.sub(r"\s+", " ", t.group(1)).strip()[:60] if t else ""}
    except Exception:
        return None

def probe_device(mac):
    row = q("SELECT ip FROM devices WHERE mac=?", (mac,), one=True)
    if not row: return None
    ip = row[0]
    def chk(p):
        s2 = socket.socket(); s2.settimeout(0.7)
        try: s2.connect((ip, p)); return p
        except Exception: return None
        finally: s2.close()
    with ThreadPoolExecutor(16) as ex:
        ports = [p for p in ex.map(chk, PROBE_PORTS) if p]
    web = [w for w in (_fingerprint_web(ip, p, p in (443, 8443)) for p in ports if p in (80, 8080, 443, 8443)) if w]
    vendor = vendor_of(mac); why = []
    ps = set(ports)
    if 62078 in ps: why.append("iPhone/iPad")
    if 7000 in ps: why.append("Apple AirPlay device")
    if ps & {8008, 8009}: why.append("Google Cast device (Chromecast, Google TV, speaker or TV)")
    if 554 in ps: why.append("IP camera / recorder")
    if ps & {631, 9100}: why.append("Printer")
    if 3389 in ps: why.append("Windows PC")
    elif 445 in ps: why.append("Windows PC or NAS")
    if 23 in ps: why.append("device with Telnet (router/camera/IoT)")
    for w in web:
        if w["title"] and not re.fullmatch(r"\d{3}.*", w["title"]): why.append(f'web page "{w["title"]}"')
    if vendor: why.insert(0, f"made by {vendor}")
    if not why:
        why.append("silent device: no open services (typical for phones, tablets, watches and smart plugs)" + (" - random Wi-Fi address hides the maker" if mac != "this-pc" and int(mac[1], 16) & 2 else ""))
    measure_rtt(mac, ip)
    res = {"ports": [{"port": p, "what": PROBE_PORTS[p]} for p in ports], "web": web, "vendor": vendor, "guess": "; ".join(why)}
    x("UPDATE devices SET probe=?, probe_ts=? WHERE mac=?", (json.dumps(res), time.time(), mac))
    return res

# ---------- wired vs Wi-Fi ----------
WIFI_RE = re.compile(r"Got new client \[([0-9A-Fa-f:]{17})\] associated from (BAND\w+)[^(]*\(([\d.]+)\s*Ghz\)", re.I)

def measure_rtt(mac, ip, n=10):
    """Ping a device n times; Wi-Fi links show higher and more variable latency than wired ones."""
    try:
        out = subprocess.run(["ping", "-n", str(n), "-w", "1000", ip], capture_output=True, text=True,
                             creationflags=NOWIN, timeout=n + 20).stdout
    except Exception:
        return None
    t = [0.5 if m[0] == "<" else float(m[1]) for m in re.findall(r"time([=<])(\d+)\s*ms", out)]
    res = {"n": n, "loss": round(100 * (1 - len(t) / n)), "ts": time.time()}
    if t:
        res.update(avg=round(statistics.mean(t), 1), max=max(t), jitter=round(statistics.pstdev(t), 1))
    x("UPDATE devices SET rtt=? WHERE mac=?", (json.dumps(res), mac))
    return res

def wifi_evidence():
    ev = {}
    for ts, msg in q("SELECT ts,msg FROM logs WHERE msg LIKE 'Got new client%' ORDER BY ts"):
        m = WIFI_RE.search(msg)
        if m: ev[m.group(1).lower()] = (f"{m.group(3)} GHz", ts)
    # ASUS: "hostapd: wl0.1: STA aa:bb:.. IEEE 802.11: associated" (wl0 = 2.4 GHz, wl1 = 5 GHz on the RT-BE86U)
    for ts, msg in q("SELECT ts,msg FROM logs WHERE msg LIKE '%hostapd: wl%: STA % associated%' AND ts>? ORDER BY ts", (time.time() - 30 * 86400,)):
        m = ASUS_WIFI_RE.search(msg)
        if m: ev[m.group(2).lower()] = ({"0": "2.4 GHz", "1": "5 GHz"}.get(m.group(1), "Wi-Fi"), ts)
    return ev
ASUS_WIFI_RE = re.compile(r"hostapd: wl(\d)[.\d]*: STA ([0-9A-Fa-f:]{17}) IEEE 802\.11: (?:re)?associated")

def link_of(mac, rtt, override, ev):
    if override in ("wired", "wifi"):
        return ("wired" if override == "wired" else "wifi"), ("Wired" if override == "wired" else "Wi-Fi"), "you set this"
    if mac in ev:
        return "wifi", f"Wi-Fi {ev[mac][0]}", "router log: joined Wi-Fi"
    if mac != "this-pc" and int(mac[1], 16) & 2:
        return "wifi", "Wi-Fi", "random address = phone/tablet"
    if mac == "this-pc":
        return "wired", "Wired (Ethernet)", "this PC's network adapter"
    if rtt and rtt.get("avg") is not None:
        if rtt["avg"] <= 1.0 and rtt["max"] <= 3 and rtt["loss"] == 0:
            return "wired", "Probably wired", "steady sub-1 ms latency"
        if rtt["avg"] >= 2.5 or rtt["max"] >= 15 or rtt["loss"] > 0:
            return "wifi", "Probably Wi-Fi", "slower, uneven latency"
        return "unknown", "Unclear", "latency in between"
    return "unknown", "Unknown", "no ping reply yet"

# ---------- device discovery ----------
SUBNET = ".".join(GATEWAY.split(".")[:3])
scan_lock = threading.Lock()
host_tried = {}

def read_arp():
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, creationflags=NOWIN, timeout=10).stdout
    except Exception:
        return {}
    res = {}
    for ip, mac in re.findall(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})\s+dynamic", out, re.I | re.M):
        if ip.startswith(SUBNET + ".") and not ip.endswith(".255"):
            res[mac.lower().replace("-", ":")] = ip
    return res

def resolve_host(ip):
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        pass
    try:   # Windows/NetBIOS name
        out = subprocess.run(["nbtstat", "-A", ip], capture_output=True, text=True, creationflags=NOWIN, timeout=5).stdout
        m = re.search(r"^\s*(\S+)\s+<00>\s+UNIQUE", out, re.M)
        if m: return m.group(1)
    except Exception:
        pass
    return None

def own_ip():
    try:
        s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s2.connect((GATEWAY, 80)); ip = s2.getsockname()[0]; s2.close(); return ip
    except Exception:
        return None

def discover(sweep=True):
    if not scan_lock.acquire(blocking=False): return
    try:
        now = time.time(); alive = set()
        if sweep:
            hosts = [f"{SUBNET}.{i}" for i in range(1, 255)]
            with ThreadPoolExecutor(32) as ex:
                for h, r in zip(hosts, ex.map(lambda h: ping(h, 400), hosts)):
                    if r is not None: alive.add(h)
        found = read_arp()
        if sweep:   # devices that block ping (Windows firewall etc.) still answer ARP during the sweep, so a fresh ARP entry counts as present
            alive.update(found.values())
        me = own_ip()
        if me:
            found = {"this-pc": me, **found}; alive.add(me)
        # 1) record every device immediately (fast); 2) resolve missing names in parallel afterwards
        todo = []
        for mac, ip in found.items():
            row = q("SELECT hostname FROM devices WHERE mac=?", (mac,), one=True)
            host = socket.gethostname() if mac == "this-pc" else (row[0] if row else None)
            x("INSERT INTO devices(mac,ip,hostname,first_seen,last_seen) VALUES(?,?,?,?,?) "
              "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, hostname=COALESCE(excluded.hostname, hostname), "
              "last_seen=COALESCE(excluded.last_seen, last_seen)",
              (mac, ip, host, now, now if ip in alive else None))
            if not host and now - host_tried.get(mac, 0) > 3600:
                host_tried[mac] = now; todo.append((mac, ip))
        if todo:
            with ThreadPoolExecutor(8) as ex:
                for (mac, ip), name in zip(todo, ex.map(lambda t: resolve_host(t[1]), todo)):
                    if name: x("UPDATE devices SET hostname=? WHERE mac=?", (name, mac))
        stale = []
        for mac, ip in found.items():
            if mac == "this-pc" or ip not in alive: continue
            r = q("SELECT rtt FROM devices WHERE mac=?", (mac,), one=True)
            old_r = json.loads(r[0]) if r and r[0] else None
            if not old_r or now - old_r.get("ts", 0) > 6 * 3600: stale.append((mac, ip))
        if stale:
            with ThreadPoolExecutor(6) as ex:
                list(ex.map(lambda t: measure_rtt(*t), stale))
    finally:
        scan_lock.release()

def devices_loop():
    while True:
        try: discover(True)
        except Exception as e: print("[devices]", e)
        time.sleep(300)

_log_counts = {"ts": 0, "d": {}}
_IP_IN_LOG = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")

def log_counts_24h():
    """Log lines per [ip] over the last 24h: one pass over the table, cached 60s (was one full scan per device)."""
    if time.time() - _log_counts["ts"] < 60: return _log_counts["d"]
    counts = {}
    for (msg,) in q("SELECT msg FROM logs WHERE ts>? AND msg LIKE '%[%'", (time.time() - 86400,)):
        for ip in set(_IP_IN_LOG.findall(msg or "")): counts[ip] = counts.get(ip, 0) + 1
    _log_counts.update(ts=time.time(), d=counts)
    return counts

def device_list():
    out = []
    counts = log_counts_24h()
    ev = wifi_evidence()
    for mac, ip, host, name, first, last, probe, pts, override, rtt in q("SELECT mac,ip,hostname,name,first_seen,last_seen,probe,probe_ts,link,rtt FROM devices WHERE last_seen>=?", (view_since(),)):
        rtt = json.loads(rtt) if rtt else None
        lk, lt, ls = link_of(mac, rtt, override, ev)
        n = counts.get(ip, 0)
        rnd = mac != "this-pc" and bool(int(mac[1], 16) & 2)
        kind = "this PC" if mac == "this-pc" else "router" if ip == GATEWAY else ("phone/tablet (random Wi-Fi address)" if rnd else "")
        wl = traffic_state["clients"].get(mac) if time.time() - traffic_state["clients_ts"] < 300 else None
        if wl and wl["wireless"] and override not in ("wired", "wifi"):      # only trust "Wi-Fi": mesh-node clients can show as wired
            lk, lt, ls = "wifi", "Wi-Fi" + (f" ({wl['rssi']} dBm)" if wl.get("rssi") else ""), "router's client list"
        if wl and not host: host = wl.get("router_name")
        out.append({"mac": mac, "ip": ip, "hostname": host, "name": name, "first_seen": first, "last_seen": last, "hint": kind, "log24h": n, "vendor": vendor_of(mac), "link": lk, "link_text": lt, "link_src": ls, "link_override": override, "rtt": rtt, "probe": json.loads(probe) if probe else None, "probe_ts": pts, "router_link": wl})
    out.sort(key=lambda d: [int(p) for p in d["ip"].split(".")])
    return out

# ---------- syslog ----------
def syslog_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", SYSLOG_PORT))
    except OSError as e:
        print(f"[syslog] cannot bind UDP {SYSLOG_PORT}: {e}")
        return
    print(f"[syslog] listening on UDP {SYSLOG_PORT}")
    while True:
        data, addr = s.recvfrom(4096)
        x("INSERT INTO logs VALUES(?,?,?)", (time.time(), addr[0], data.decode("utf8", "replace").strip()))

# ---------- analysis ----------
def stats(hours):
    since = vs(time.time() - hours * 3600)
    n, ok = q("SELECT COUNT(*), SUM(state='OK') FROM samples WHERE ts>?", (since,), one=True)
    ev = q("SELECT start,end,kind,detail FROM events WHERE start>? AND COALESCE(dismissed,0)=0 AND kind!='PLANNED_REBOOT' ORDER BY start", (since,))
    for ds, de in q("SELECT start,end FROM events WHERE (COALESCE(dismissed,0)=1 OR kind='PLANNED_REBOOT') AND COALESCE(end,?)>? AND start<?", (time.time(), since, time.time())):
        dn, dok = q("SELECT COUNT(*), SUM(state='OK') FROM samples WHERE ts>? AND ts BETWEEN ? AND ?", (since, ds, de or time.time()), one=True)
        n, ok = (n or 0) - (dn or 0), (ok or 0) - (dok or 0)        # dismissed outages and planned reboots don't count against uptime
    return {"samples": n or 0, "uptime_pct": round(100 * (ok or 0) / n, 3) if n else None, "events": ev}

def suggestions():
    out = []
    ev7 = q("SELECT start,end,kind FROM events WHERE start>? AND COALESCE(dismissed,0)=0 AND kind!='PLANNED_REBOOT' ORDER BY start", (vs(time.time() - 7 * 86400),))
    kinds = {}
    for s, e, k in ev7: kinds[k] = kinds.get(k, 0) + 1
    gw_avg, gw_max = q("SELECT AVG(gw), MAX(gw) FROM samples WHERE ts>? AND gw IS NOT NULL", (vs(time.time() - 86400),), one=True)
    n24, loss = q("SELECT COUNT(*), SUM(gw IS NULL) FROM samples WHERE ts>?", (vs(time.time() - 86400),), one=True)
    if not ev7:
        out.append(("ok", "No outages recorded in the last 7 days of monitoring.",
                    "Keep the monitor running; it needs to be running when a crash occurs to capture it."))
    if kinds.get("ROUTER_HUNG"):
        out.append(("bad", f"{kinds['ROUTER_HUNG']} 'hung router' event(s): router answers ping but web UI and DNS are dead.",
                    "Classic firmware lockup/memory exhaustion. Check for newer router firmware (yours: " + state["info"]["firmware"] + "). Reduce load: disable DLNA/USB sharing, UPnP, and unused port forwards. Consider a scheduled reboot (Administration > System > Reboot Scheduler) at a quiet hour."))
    if kinds.get("ROUTER_DOWN"):
        out.append(("bad", f"{kinds['ROUTER_DOWN']} event(s) where the router stopped responding entirely.",
                    "Either a full crash/reboot or a local issue. Open an outage's detail: if the PC's Ethernet adapter was also down, suspect the cable/NIC. Otherwise check router power adapter (a failing one causes random reboots), ventilation and heat. Note the time vs. any router syslog lines."))
    if kinds.get("WAN_DOWN"):
        out.append(("warn", f"{kinds['WAN_DOWN']} event(s) where the router was fine but the internet was unreachable.",
                    "Likely ISP/FTTP side: check the ONT (fibre box) lights, especially the optical/PON light (should be solid, not off/blinking red); check the fibre patch lead and the cable between the ONT and router; report to your ISP with the timestamps."))
    if kinds.get("DNS_FAIL"):
        out.append(("warn", f"{kinds['DNS_FAIL']} event(s) where the router's DNS proxy failed but the internet worked.",
                    "Set your PC/router DHCP DNS to 1.1.1.1 / 8.8.8.8 directly instead of the router's DNS relay."))
    wl = wan_lease()
    if wl["status"] == "stale":
        out.insert(0, ("bad", f"WAN link looks stuck: internet is down but the router is up, and its ISP lease has not renewed for {int(wl['ack_age']//60)} min.",
                       "Use Restart WAN in the dashboard Settings: the router asks the ISP for a fresh lease in a few seconds and keeps Wi-Fi up. If the internet is not back 2 min later, power-cycle the router (off 30s, on)."))
    elif wl["status"] == "late":
        out.insert(0, ("bad", f"ISP lease renewal missed: no renewal for {int(wl['ack_age'])}s (normal 450s). Internet will likely drop in ~{max(0, int(wl['secs_left'] // 60))} min.",
                       "Act now to avoid the outage: use Restart WAN in the dashboard Settings (a few seconds offline). If it is not back 2 min later, power-cycle the router."))
    elif wl["status"] == "unknown":
        out.append(("info", "WAN-stuck detection is paused: no recent router syslog.", "Check that the router still sends logs to this PC (UDP 514)."))
    slow, tot = q("SELECT SUM(gw>30), COUNT(*) FROM samples WHERE ts>? AND gw IS NOT NULL", (vs(time.time() - 86400),), one=True)
    if slow and tot and (slow >= 5 and slow / tot > 0.002):   # a lone blip is not a trend
        out.append(("warn", f"Router latency was over 30 ms in {slow} of {tot} checks in the last 24h (worst {gw_max:.0f} ms, avg {gw_avg:.1f} ms).",
                    "On a wired LAN this should stay <5 ms. Repeated spikes suggest router CPU overload or a busy/bad cable."))
    if n24 and loss and loss / n24 > 0.005:
        out.append(("warn", f"{100*loss/n24:.2f}% packet loss to the router in the last 24h.", "Try another LAN cable/port."))
    got = q("SELECT COUNT(*) FROM logs WHERE src=? AND ts>?", (GATEWAY, time.time() - 86400), one=True)[0]
    if not got:   # only suggest this until router logs are actually arriving
        out.append(("info", "Enable router logs for root-cause evidence.",
                    "In the router UI go to System Log > General Log, set Remote Log Server to this PC's IP and port 514. Allow Python through Windows Firewall (UDP 514, private network)."))
    return out

# ---------- log insights ----------
RE_ATT = re.compile(r"ATT:\d+\[([^\]]*)\]\[([^\]]*)\]\[([^\]]*)\]")
RE_MAC = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")

def _peak(ts, win):
    """Most events inside any window of `win` seconds (ts sorted)."""
    best, j = 0, 0
    for i, t in enumerate(ts):
        while t - ts[j] > win: j += 1
        best = max(best, i - j + 1)
    return best

def loginsights():
    now = time.time()
    rows = q("SELECT ts,msg FROM logs WHERE ts>? ORDER BY ts", (vs(now - 24 * 3600),))
    # 1) unsolicited-packet (ATT) alerts per LAN device
    att, wan = {}, 0
    for t, m in rows:
        a = RE_ATT.search(m)
        if not a: continue
        kind, ip, iface = a.groups()
        if iface.startswith("WAN"): wan += 1; continue
        att.setdefault(ip if ip != "(null)" else "unknown", []).append(t)
    noisy = []
    for ip, ts in att.items():
        buckets = [0] * 24
        for t in ts: buckets[min(23, int((now - t) // 3600))] += 1
        noisy.append({"ip": ip, "h1": sum(1 for t in ts if t > now - 3600), "h24": len(ts),
                      "burst": _peak(ts, 10), "buckets": buckets[::-1], "last": ts[-1]})
    noisy.sort(key=lambda d: (d["h1"], d["h24"]), reverse=True)
    # 2) DHCP health
    naks = [t for t, m in rows if "sending NAK" in m]
    req, disc, wan_ack = {}, {}, []
    for t, m in rows:
        mc = RE_MAC.search(m)
        if "receive REQUEST" in m and mc: req.setdefault(mc.group(1).lower(), []).append(t)
        elif "receive DISCOVER" in m and mc: disc.setdefault(mc.group(1).lower(), []).append(t)
        elif "Client receive ACK" in m:
            ip = re.search(r"IP=([\d.]+)", m); wan_ack.append((t, ip.group(1) if ip else "?"))
    loops = []
    for mac, ts in list(req.items()) + [(k + " (discover)", v) for k, v in disc.items()]:
        pk = _peak(ts, 600)       # leases last 24h, 8+ requests in 10 min means a client is stuck
        if pk >= 8: loops.append({"mac": mac, "burst": pk, "total": len(ts), "last": ts[-1]})
    loops.sort(key=lambda d: d["burst"], reverse=True)
    base = (q("SELECT MIN(first_seen) FROM devices", one=True) or [None])[0] or now   # the first scan finds everything already on the network
    new_dev = q("SELECT mac,ip,name,hostname,first_seen FROM devices WHERE first_seen>? AND first_seen>? ORDER BY first_seen DESC", (now - 24 * 3600, base + 600))
    dhcp = {"naks": len(naks), "loops": loops, "wan_renewals": len(wan_ack), "wan_ips": sorted({i for _, i in wan_ack}),
            "wan_last": wan_ack[-1][0] if wan_ack else None, "requests": sum(len(v) for v in req.values()),
            "new_devices": [{"mac": r[0], "ip": r[1], "name": r[2] or r[3], "first_seen": r[4]} for r in new_dev if r[0] != "this-pc"]}
    # 3) router log lines around each outage
    evs = q("SELECT id,start,end,kind FROM events WHERE start>? AND COALESCE(dismissed,0)=0 AND kind!='PLANNED_REBOOT' ORDER BY start DESC LIMIT 20", (vs(now - 7 * 86400),))
    outs = []
    for eid, s, e, k in evs:
        lo, hi = s - 90, (e or now) + 90
        ls = q("SELECT ts,msg FROM logs WHERE ts BETWEEN ? AND ? ORDER BY ts", (lo, hi))
        sig = [l for l in ls if not RE_ATT.search(l[1])]      # keep the meaningful lines first
        outs.append({"id": eid, "start": s, "end": e, "kind": k, "total": len(ls),
                     "lines": (sig + [l for l in ls if RE_ATT.search(l[1])])[:40],
                     "before": q("SELECT COUNT(*) FROM logs WHERE ts BETWEEN ? AND ?", (s - 90, s), one=True)[0]})
    last = q("SELECT MAX(ts), COUNT(*) FROM logs WHERE src=?", (GATEWAY,), one=True)
    # 4) log silence: stretches where the router sent nothing (it normally logs every few minutes at most)
    lt = [r[0] for r in q("SELECT ts FROM logs WHERE src=? AND ts>? ORDER BY ts", (GATEWAY, vs(now - 24 * 3600)))]
    pairs = list(zip(lt, lt[1:])) + ([(lt[-1], None)] if lt else [])
    evall = q("SELECT start,end,kind FROM events WHERE start>? ", (vs(now - 25 * 3600),))
    gaps = []
    for a, b in pairs:
        if (b or now) - a < 300: continue
        n = q("SELECT COUNT(*) FROM samples WHERE ts BETWEEN ? AND ?", (a, b or now), one=True)[0]
        kinds = sorted({k for s, e, k in evall if s < (b or now) + 60 and (e or now) > a - 60})
        why = "monitor" if n < ((b or now) - a) / 60 else "outage" if kinds else "silent"   # no pings recorded = this PC's monitor was off
        gaps.append({"start": a, "end": b, "len": (b or now) - a, "why": why, "kinds": kinds})
    longest = max([(b or now) - a for a, b in pairs] or [0])
    silence = {"cur": (now - lt[-1]) if lt else None, "longest": longest, "gaps": gaps[::-1][:8], "count": len(gaps)}
    return {"now": now, "att": {"devices": noisy, "wan": wan}, "dhcp": dhcp, "outages": outs, "silence": silence,
            "log_last": last[0], "log_total": last[1], "reboots": reboot_insight(now)}

def reboot_insight(now):
    """Planned reboots of the last 30 days with their timelines and router log lines, plus scheduled slots that didn't go to plan."""
    items = []
    for eid, s, e, det, dis in q("SELECT id,start,end,detail,COALESCE(dismissed,0) FROM events WHERE kind='PLANNED_REBOOT' AND start>? ORDER BY start DESC", (vs(now - 30 * 86400),)):
        d = json.loads(det or "{}")
        ls = q("SELECT ts,msg FROM logs WHERE src=? AND ts BETWEEN ? AND ? ORDER BY ts", (GATEWAY, s - 60, (e or now) + 60))
        sig = [l for l in ls if not RE_ATT.search(l[1])]
        items.append({"id": eid, "start": s, "end": e, "planned": d.get("planned"), "reboot": d.get("reboot"), "dismissed": bool(dis),
                      "scheduled": "schedule" in (d.get("planned") or ""), "log_total": len(ls), "lines": sig[:40]})
    # scheduled slots (last 7 days, after the first scheduled reboot was seen) with the monitor running but no planned reboot recorded
    sched, problems = router_reboot_schedule(), []
    first = min([i["start"] for i in items if i["scheduled"]], default=None)
    if sched and first:
        for back in range(8):
            day = datetime.date.today() - datetime.timedelta(days=back)
            if not sched_on(sched, day): continue
            slot = datetime.datetime.combine(day, datetime.time(sched["hour"], sched["minute"])).timestamp()
            if slot < first - 60 or slot > now - 600 or slot < now - 7 * 86400: continue
            if any(abs(i["start"] - slot) <= 360 for i in items): continue
            watched = q("SELECT COUNT(*) FROM samples WHERE ts BETWEEN ? AND ?", (slot - 60, slot + 300), one=True)[0]
            if watched < 30: continue                         # monitor wasn't running: can't tell
            ev = q("SELECT id,start,end,kind FROM events WHERE start BETWEEN ? AND ? ORDER BY start LIMIT 1", (slot - 60, slot + 300), one=True)
            problems.append({"slot": slot, "what": "overran" if ev else "missed",
                             "event": {"id": ev[0], "start": ev[1], "end": ev[2], "kind": ev[3]} if ev else None})
    return {"schedule": sched, "items": items, "problems": problems}

# ---------- web ----------
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, o):
        b = json.dumps(o).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    ICONS = {"/favicon.ico": "image/x-icon", "/icon.svg": "image/svg+xml", "/icon-180.png": "image/png"}
    def do_GET(self):
        u = urlparse(self.path); p = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            b = open(os.path.join(HERE, "index.html"), "rb").read()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        elif u.path in self.ICONS:
            b = open(os.path.join(HERE, u.path[1:]), "rb").read()
            self.send_response(200); self.send_header("Content-Type", self.ICONS[u.path])
            self.send_header("Cache-Control", "max-age=86400")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        elif u.path == "/api/summary":
            d = {"info": state["info"], "state": state["cur"], "last": state["last"], "now": time.time()}
            for h in (1, 24, 168):
                s = stats(h); d[f"h{h}"] = {"uptime_pct": s["uptime_pct"], "outages": len(s["events"])}
            d["wan_lease"] = wan_lease()
            d["monitoring_since"] = q("SELECT MIN(ts) FROM samples WHERE ts>=?", (view_since(),), one=True)[0]
            self.send_json(d)
        elif u.path == "/api/series":
            hrs = float(p.get("hours", ["1"])[0]); since = vs(time.time() - hrs * 3600)
            rows = q("SELECT ts,gw,web,dns,net1,net2,pubdns,state FROM samples WHERE ts>? ORDER BY ts", (since,))
            if len(rows) > 1500:
                # Thin to ~1500 points by keeping the first sample in each clock-aligned time slot.
                # Slots are fixed to the clock (not to the window start), so the same samples are
                # kept on every refresh and the chart doesn't reshuffle as the window slides.
                b = hrs * 3600 / 1500; out = []; last = None
                for r in rows:
                    k = int(r[0] // b)
                    if k != last: out.append(r); last = k
                rows = out
            self.send_json(rows)
        elif u.path == "/api/events":
            rows = q("SELECT id,start,end,kind,detail,COALESCE(dismissed,0) FROM events WHERE start>=? ORDER BY start DESC LIMIT 100", (view_since(),))
            self.send_json([{"id": r[0], "start": r[1], "end": r[2], "kind": r[3], "detail": json.loads(r[4] or "{}"), "dismissed": bool(r[5])} for r in rows])
        elif u.path == "/api/archive":
            eid = p.get("id", [None])[0]
            if eid is None:
                rows = q("SELECT event_id,start,end,kind,final,(SELECT COUNT(*) FROM arch_logs l WHERE l.event_id=a.event_id),(SELECT COUNT(*) FROM arch_samples s WHERE s.event_id=a.event_id) FROM arch_events a WHERE start>=? ORDER BY start DESC", (view_since(),))
                self.send_json([{"id": r[0], "start": r[1], "end": r[2], "kind": r[3], "final": bool(r[4]), "logs": r[5], "samples": r[6]} for r in rows])
            else:
                self.send_json({"event": q("SELECT start,end,kind,detail FROM arch_events WHERE event_id=?", (eid,), one=True),
                                "logs": q("SELECT ts,src,msg FROM arch_logs WHERE event_id=? ORDER BY ts", (eid,)),
                                "samples": q("SELECT ts,gw,web,dns,net1,net2,pubdns,state FROM arch_samples WHERE event_id=? ORDER BY ts", (eid,))})
        elif u.path == "/api/daily":
            cols = [r[1] for r in q("PRAGMA table_info(daily_summary)")]
            self.send_json([dict(zip(cols, r)) for r in q("SELECT * FROM daily_summary WHERE day>=? ORDER BY day DESC", (first_full_day(),))])
        elif u.path == "/api/logs":
            rows = q("SELECT ts,src,msg FROM logs WHERE ts>=? ORDER BY ts DESC LIMIT 300", (view_since(),))
            self.send_json(rows)
        elif u.path == "/api/loginsights":
            self.send_json(loginsights())
        elif u.path == "/api/suggestions":
            self.send_json(suggestions())
        elif u.path == "/api/devices":
            self.send_json(device_list())
        elif u.path == "/api/traffic":
            hrs = min(float(p.get("hours", ["1"])[0]), 24 * 30)
            self.send_json({"series": traffic_series(hrs), "ref": traffic_reference(), "plan": plan_speeds(),
                            "error": traffic_state["error"], "ok_ts": traffic_state["ok_ts"], "busy_fraction": BUSY_FRACTION})
        elif u.path == "/api/device_traffic":
            hrs = min(float(p.get("hours", ["1"])[0]), 24 * 30); now = time.time()
            dev_state["viewed"] = now                     # an open dashboard keeps per-device collection alive
            self.send_json({"devices": device_usage(vs(now - hrs * 3600), now + 60), "now": device_traffic_now(),
                            "error": dev_state["error"], "ok_ts": dev_state["rates_ts"], "on": device_traffic_on()})
        elif u.path == "/api/device_apps":
            mac = p.get("mac", [""])[0].lower(); dura = p.get("dura", ["24"])[0]
            if not RE_MAC.fullmatch(mac) or dura not in ("24", "7", "31"): return self.send_error(400)
            try:
                want_sites = p.get("sites", [""])[0] == "1"
                def read(r):
                    apps = r.analyzer("apps", mac, int(dura))
                    if not want_sites: return apps, None
                    on = r.nvram("bwdpi_wh_enable").get("bwdpi_wh_enable") == "1"     # router's Web History
                    return apps, (r.web_history(mac) if on else None)
                apps, hist = router_call(read)
                out = {"apps": sorted(apps, key=lambda a: -(a[1] + a[2]))}
                if want_sites:
                    sites = {}
                    for ts, dom in hist or []:
                        sv = sites.setdefault(dom, {"domain": dom, "visits": 0, "last": ts})
                        sv["visits"] += 1; sv["last"] = max(sv["last"], ts)
                    out.update(web_history=hist is not None, sites=sorted(sites.values(), key=lambda x: -x["last"]))
                self.send_json(out)
            except Exception as e:
                self.send_json({"error": f"{e.__class__.__name__}: {e}"[:200]})
        elif u.path == "/api/settings":
            self.send_json({"auto_fix": auto_fix_on(), "has_password": bool(router_api and router_api.has_password()),
                            "api": router_api is not None, "editable": self.client_address[0] == "127.0.0.1",
                            "ntfy_set": bool(ntfy_topic()), "ntfy_env": bool(os.environ.get("NTFY_TOPIC")), "ntfy_server": NTFY_SERVER,
                            "ntfy_topic": ntfy_topic() if self.client_address[0] == "127.0.0.1" else None,   # the topic is the only secret: not shown to other devices
                            "autofix": {k: autofix[k] for k in ("busy", "last", "result")}, "manual": manual, "auto_reboot": auto_reboot_on(),
                            "planned_ignore": planned_ignore_on(), "reboot_schedule": router_reboot_schedule(), "reboot_schedule_error": reboot_sched["error"]})
        else:
            self.send_error(404)
    def do_POST(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if self.client_address[0] != "127.0.0.1" or host not in ("127.0.0.1", "localhost") or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.send_error(403)
        try: body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        except Exception: body = {}
        if self.path == "/api/device":
            name = re.sub(r"[<>&\x00-\x1f]", "", str(body.get("name") or "")).strip()[:40] or None
            x("UPDATE devices SET name=? WHERE mac=?", (name, str(body.get("mac"))))
            self.send_json({"ok": True})
        elif self.path == "/api/link":
            v = str(body.get("link"))
            x("UPDATE devices SET link=? WHERE mac=?", (v if v in ("wired", "wifi") else None, str(body.get("mac"))))
            self.send_json({"ok": True})
        elif self.path == "/api/probe":
            mac = str(body.get("mac"))
            self.send_json({"ok": True, "result": probe_device(mac)})
        elif self.path == "/api/event/dismiss":
            try: eid = int(body.get("id"))
            except (TypeError, ValueError): return self.send_error(400)
            row = q("SELECT end FROM events WHERE id=?", (eid,), one=True)
            if not row or row[0] is None: return self.send_error(400)      # unknown or still-ongoing outage
            x("UPDATE events SET dismissed=? WHERE id=?", (1 if body.get("dismissed", True) else 0, eid))
            self.send_json({"ok": True})
        elif self.path == "/api/settings":
            out = {"ok": True}
            if "planned_reboot_ignore" in body:
                save_settings(planned_reboot_ignore=bool(body["planned_reboot_ignore"]))
                x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", f"Settings: planned reboots {'not counted' if body['planned_reboot_ignore'] else 'counted'} as outages"))
            for k in ("plan_down_mbps", "plan_up_mbps"):
                if k in body:
                    try: v = float(body[k]) if body[k] not in (None, "") else None
                    except (TypeError, ValueError): return self.send_json({"ok": False, "error": "Plan speed must be a number of Mbps."})
                    if v is not None and not 0 < v <= 10000: return self.send_json({"ok": False, "error": "Plan speed must be between 0 and 10000 Mbps."})
                    save_settings(**{k: v})
                    x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", f"Settings: internet plan {'download' if 'down' in k else 'upload'} speed " + (f"set to {v:g} Mbps" if v else "cleared (using observed peak)")))
            if body.get("reboot_schedule_refresh"):
                out["reboot_schedule"] = router_reboot_schedule(force=True)
            if "auto_reboot" in body:
                save_settings(auto_reboot=bool(body["auto_reboot"]))
                x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", f"Settings: auto-reboot turned {'on' if body['auto_reboot'] else 'off'}"))
            if "device_traffic" in body:
                save_settings(device_traffic=bool(body["device_traffic"])); dev_state["viewed"] = time.time()
                if not body["device_traffic"]: stop_device_traffic()
                x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", f"Settings: per-device traffic collection turned {'on' if body['device_traffic'] else 'off'}"))
            if "auto_fix" in body:
                save_settings(auto_fix=bool(body["auto_fix"]))
                x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", f"Settings: auto-fix turned {'on' if body['auto_fix'] else 'off'}"))
            if body.get("router_password"):
                if router_api is None: return self.send_json({"ok": False, "error": "router_api.py is missing"})
                pw, user = str(body["router_password"]), str(body.get("router_user") or "").strip()
                if not user: return self.send_json({"ok": False, "error": "Enter the router admin username too."})
                try: router_api.Router().login(user, pw, force=True).logout()      # only save a login that actually works
                except Exception as e: return self.send_json({"ok": False, "error": f"Router rejected the login: {e}. It asks for a CAPTCHA after 2 wrong tries: check the details in a browser first."})
                router_api.save_password(pw, user)
                x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", "Settings: router admin password updated (verified)"))
                out["password"] = "saved"
            if "ntfy_topic" in body:
                t = str(body["ntfy_topic"] or "").strip()
                if t and not NTFY_RE.match(t):
                    return self.send_json({"ok": False, "error": "Topic can only use letters, numbers, - and _ (max 64)."})
                set_ntfy_topic(t)
                x("INSERT INTO logs VALUES(?,?,?)", (time.time(), "monitor", "Settings: phone alert topic " + ("changed" if t else "removed (phone alerts off)")))
                out["ntfy"] = "saved" if t else "removed"
            if body.get("ntfy_test"):
                try: push_now("Router monitor test", "Test alert from your router monitor. If you see this, phone alerts work.")
                except Exception as e: return self.send_json({"ok": False, "error": f"Push failed: {e}"})
                out["ntfy"] = "sent"
            if body.get("test"):
                try: out["wan"] = router_api.session().wan_status()
                except Exception as e: return self.send_json({"ok": False, "error": str(e)})
            self.send_json(out)
        elif self.path == "/api/router":
            action = str(body.get("action"))
            if action not in MANUAL_NAMES: return self.send_error(400)
            err = start_manual(action)
            self.send_json({"ok": False, "error": err} if err else {"ok": True})
        elif self.path == "/api/scan":
            threading.Thread(target=discover, daemon=True).start(); self.send_json({"ok": True})
        else:
            self.send_error(404)

if __name__ == "__main__":
    ThreadingHTTPServer.allow_reuse_address = False   # Windows would otherwise let a 2nd copy silently share the port
    try:
        BIND = "0.0.0.0" if os.environ.get("LAN") == "1" else "127.0.0.1"   # LAN=1 -> reachable from phone (read-only; POSTs still localhost-only)
        server = ThreadingHTTPServer((BIND, UI_PORT), H)
    except OSError:
        sys.exit(f"Port {UI_PORT} is already in use - another monitor is probably running. Close it first.")
    try: summarize_pending()
    except Exception as e: print("[daily]", e)
    state["info"] = router_info()       # the first read (at import) ran before router_api was loaded
    threading.Thread(target=monitor_loop, daemon=True).start()
    threading.Thread(target=syslog_loop, daemon=True).start()
    load_oui()
    threading.Thread(target=devices_loop, daemon=True).start()
    threading.Thread(target=traffic_loop, daemon=True).start()
    print(f"Router monitor: gateway {GATEWAY} -> http://127.0.0.1:{UI_PORT}  (Ctrl+C to stop)")
    if BIND == "0.0.0.0":
        try: print(f"  LAN access (phone): http://{socket.gethostbyname(socket.gethostname())}:{UI_PORT}")
        except OSError: print(f"  LAN access on port {UI_PORT} (run ipconfig for this PC's IP)")
    server.serve_forever()
