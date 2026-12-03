"""Minimal client for the ASUS RT-BE86U local web API (Asuswrt, login_v2). Stdlib only, LAN only.

The admin username + password are stored encrypted with Windows DPAPI (only this Windows user on this PC can decrypt them).

    python router_api.py set-password   # type the router admin username + password (hidden); stored encrypted
    python router_api.py test           # log in and read WAN status (changes nothing)
    python router_api.py renew          # restart the router's WAN connection: fresh ISP lease, a few seconds without internet
    python router_api.py reboot         # restart the router, ~2-3 min without Wi-Fi or internet
    python router_api.py get <hooks>    # read appGet.cgi hooks, e.g.  get "nvram_get(productid);uptime()"

The router asks for a CAPTCHA after 2 wrong logins and needs a factory reset after 10, so a refused login blocks
all further automatic logins (file login_blocked.txt) until the password is saved again.
"""
import base64, ctypes, ctypes.wintypes as wt, getpass, hashlib, http.client, json, os, random, re, string, sys, time
from urllib.parse import urlencode

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET_FILE = os.path.join(HERE, "router_password.dpapi")
BLOCK_FILE = os.path.join(HERE, "login_blocked.txt")
GATEWAY = os.environ.get("ROUTER_IP", "192.168.50.1")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) RouterMonitor/2.0"

# ---------- DPAPI ----------
class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

def _dpapi(data, protect):
    buf = ctypes.create_string_buffer(data, len(data))
    i, o = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(i), None, None, None, None, 0, ctypes.byref(o)):
        raise OSError("DPAPI failed")
    try: return ctypes.string_at(o.pbData, o.cbData)
    finally: ctypes.windll.kernel32.LocalFree(o.pbData)

def save_password(pw, user="admin"):
    with open(SECRET_FILE, "wb") as f: f.write(_dpapi(json.dumps({"user": user, "password": pw}).encode("utf8"), True))
    if os.path.exists(BLOCK_FILE): os.remove(BLOCK_FILE)

def load_creds():
    """(user, password), or None. The old D-Link file held a bare password with no username: treated as not saved."""
    if not os.path.exists(SECRET_FILE): return None
    with open(SECRET_FILE, "rb") as f: raw = _dpapi(f.read(), False).decode("utf8")
    try: d = json.loads(raw)
    except ValueError: return None
    return (d["user"], d["password"]) if isinstance(d, dict) and d.get("user") else None

def load_password():
    c = load_creds(); return c[1] if c else None

def has_password():
    try: return load_creds() is not None
    except Exception: return False

def login_blocked():
    if not os.path.exists(BLOCK_FILE): return None
    with open(BLOCK_FILE, encoding="utf8") as f: return f.read().strip() or "a login was refused"

def _block(why):
    with open(BLOCK_FILE, "w", encoding="utf8") as f: f.write(f"{time.strftime('%Y-%m-%d %H:%M')} {why}")

# ---------- HTTP ----------
class RouterError(Exception): pass

def _hex(v):
    try: return int(str(v), 16)
    except (TypeError, ValueError): return None

class Router:
    def __init__(self, host=GATEWAY, timeout=8):
        self.host, self.timeout, self.token = host, timeout, None

    def _req(self, method, path, body=None, ctype="application/x-www-form-urlencoded", referer="/"):
        h = {"User-Agent": UA, "Referer": f"http://{self.host}{referer}"}
        if body is not None: h["Content-Type"] = ctype
        if self.token: h["Cookie"] = f"asus_token={self.token}"
        c = http.client.HTTPConnection(self.host, 80, timeout=self.timeout)
        try:
            c.request(method, path, body.encode("utf8") if isinstance(body, str) else body, h)
            r = c.getresponse(); return r, r.read().decode("utf8", "replace")
        finally: c.close()

    def login_state(self):
        """The login page's own counters: {"error_num": failed attempts, "error_status": ..., "lock_time": ...}."""
        _, html = self._req("GET", "/Main_Login.asp")
        m = re.search(r"var login_info = tryParseJSON\('(\{.*?\})'\)", html)
        return json.loads(m.group(1)) if m else {}

    def login(self, user, password, force=False):
        """Same steps as the router's sign-in page: nonce, then sha256(user:nonce:password:cnonce) to login_v2.cgi.
        Unless force=True (a person typing the password), refuses to try while blocked or after any failed attempt."""
        if not force:
            b = login_blocked()
            if b: raise RouterError(f"automatic login paused after a refused login ({b}); save the router password again")
            st = self.login_state()
            if st.get("error_num", 0) >= 1:
                raise RouterError(f"router shows {st['error_num']} failed login(s) (CAPTCHA after 2); not trying automatically")
        rid = "".join(random.choices(string.ascii_letters + string.digits, k=10))
        _, js = self._req("POST", "/get_Nonce.cgi", json.dumps({"id": rid}), "application/json", "/Main_Login.asp")
        nonce = json.loads(js).get("nonce")
        if not nonce: raise RouterError("router gave no login nonce")
        cnonce = "".join(random.choices(string.ascii_letters + string.digits, k=32))
        auth = hashlib.sha256(f"{user}:{nonce}:{password}:{cnonce}".encode("utf8")).hexdigest()
        form = {"group_id": "", "action_mode": "", "action_script": "", "action_wait": "5", "current_page": "Main_Login.asp",
                "next_page": "", "login_authorization": auth, "id": rid, "cnonce": cnonce, "login_captcha": ""}
        r, _ = self._req("POST", "/login_v2.cgi", urlencode(form), referer="/Main_Login.asp")
        m = re.search(r"asus_token=([^;,\s]+)", r.getheader("Set-Cookie") or "")
        if not m:
            st = {}
            try: st = self.login_state()
            except Exception: pass
            _block(f"login refused (router error_status {st.get('error_status')}, failed attempts {st.get('error_num')})")
            raise RouterError(f"login refused; failed attempts on the router: {st.get('error_num', '?')}. Automatic logins are paused.")
        self.token = m.group(1)
        return self

    def logout(self):
        try: self._req("GET", "/Logout.asp")
        except Exception: pass
        self.token = None

    def get(self, hooks):
        """appGet.cgi: e.g. get("nvram_get(wan0_ipaddr);uptime()") -> dict. Raises RouterError when the session has expired."""
        _, txt = self._req("POST", "/appGet.cgi", urlencode({"hook": hooks}))
        try: return json.loads(txt)
        except ValueError:
            if "Main_Login" in txt or "error_status" in txt or not txt.strip(): raise RouterError("router session expired")
            raise RouterError("unexpected reply: " + txt[:120])

    def nvram(self, *names):
        d = self.get(";".join(f"nvram_get({n})" for n in names))
        return {n: d.get(n) for n in names}

    def service(self, rc_service):
        """Run a router service the way the web UI's Apply does (e.g. 'restart_wan_if 0', 'reboot')."""
        r, txt = self._req("POST", "/applyapp.cgi", urlencode({"action_mode": "apply", "rc_service": rc_service}))
        return f"HTTP {r.status} {txt.strip()[:80]}"

    # ---- what the monitor uses ----
    def info(self):
        d = self.nvram("productid", "firmver", "buildno", "extendno", "odmpid")
        fw = ".".join(v for v in (d["firmver"], d["buildno"]) if v) + (f"_{d['extendno']}" if d["extendno"] else "")
        return {"vendor": "ASUS", "model": d["odmpid"] or d["productid"] or "ASUS", "firmware": fw or "?", "hardware": "?", "ip": self.host}

    def wan_state(self):
        """WAN status from nvram: ip, gateway, lease length, and the router's uptime and lease expiry (both router-uptime seconds)."""
        d = self.nvram("wan0_state_t", "wan0_sbstate_t", "wan0_auxstate_t", "wan0_ipaddr", "wan0_gateway", "wan0_lease", "wan0_expires", "wan0_proto")
        up = self.get("uptime()").get("uptime", "")
        m = re.search(r"\((\d+) secs", up)
        num = lambda v: int(v) if str(v or "").lstrip("-").isdigit() else None
        return {"state": num(d["wan0_state_t"]), "sbstate": num(d["wan0_sbstate_t"]), "auxstate": num(d["wan0_auxstate_t"]),
                "ip": d["wan0_ipaddr"] or None, "gateway": d["wan0_gateway"] or None, "proto": d["wan0_proto"],
                "lease": num(d["wan0_lease"]), "expires": num(d["wan0_expires"]), "uptime": int(m.group(1)) if m else None}

    def wan_status(self):
        w = self.wan_state()
        return {"status": "connected" if w["state"] == 2 and w["ip"] not in (None, "0.0.0.0") else f"state {w['state']}", "ip": w["ip"]}

    def wan_ip(self):
        return self.wan_state()["ip"]

    def netdev(self):
        """Cumulative byte counters per interface group: {"INTERNET": (rx, tx), "WIRED": ..., "WIRELESS0": ...}."""
        _, txt = self._req("POST", "/appGet.cgi", urlencode({"hook": "netdev(appobj)"}))
        if "netdev" not in txt: raise RouterError("router session expired")
        return {k: (int(rx, 16), int(tx, 16)) for k, rx, tx in re.findall(r"'(\w+)':\{rx:(0x[0-9a-fA-F]+),tx:(0x[0-9a-fA-F]+)\}", txt)}

    def clients(self):
        """Connected devices: {mac: {"name", "ip", "wireless": 0 wired / 1 2.4G / 2 5G / 3+ other, "rssi", "rate_tx", "rate_rx", "online"}}."""
        d = self.get("get_clientlist()").get("get_clientlist", {})
        out = {}
        for mac, c in d.items():
            if not isinstance(c, dict) or not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac): continue
            n = lambda k: int(float(c[k])) if re.fullmatch(r"-?\d+(\.\d+)?", str(c.get(k, ""))) else None
            out[mac.lower()] = {"name": c.get("nickName") or c.get("name") or None, "ip": c.get("ip") or None,
                                "wireless": n("isWL") or 0, "rssi": n("rssi"), "rate_tx": n("curTx"), "rate_rx": n("curRx"),
                                "online": str(c.get("isOnline", "1")) == "1"}
        return out

    # ---- Traffic Analyzer (needs "Traffic Analyzer > Statistic" on, nvram bwdpi_db_enable=1). Internet traffic only. ----
    def _script(self, path):
        _, txt = self._req("GET", path)
        if "Main_Login" in txt: raise RouterError("router session expired")
        return txt

    def device_counters(self):
        """Live per-device byte counters, as the router's Bandwidth Monitor page reads them: {mac: (bytes up, bytes down)}.
        Only devices with open internet connections are listed, and a value is the sum over the device's current
        connections, so it drops when a connection closes."""
        txt = self._script("/getTraffic.asp")
        if "array_traffic" not in txt: raise RouterError("unexpected reply: " + txt.strip()[:120])
        return {m.lower(): (int(u), int(d)) for m, u, d in re.findall(r'\["([0-9A-Fa-f:]{17})",\s*"(\d+)",\s*"(\d+)"\]', txt)}

    def analyzer(self, kind, client="all", dura=24, end=None):
        """Traffic Analyzer history over the dura hours (24) or days (7, 31) before `end` (default now).
        kind "clients": [(mac, bytes up, bytes down)] per device; kind "apps": [(app, up, down)] for `client` (a MAC or "all")."""
        path = "/getAppTraffic.asp" if kind == "clients" else "/getWanTraffic.asp"
        txt = self._script(f"{path}?client={client.upper() if client != 'all' else client}&mode=detail&dura={int(dura)}&date={int(end or time.time())}")
        m = re.search(r"array_statistics = (\[.*\]);", txt, re.S)
        rows = json.loads(m.group(1)) if m else []
        return [(n.lower() if kind == "clients" else n, int(u), int(d)) for n, u, d in rows]

    def set_web_history(self, on=True):
        """Switch the router's Web History (Adaptive QoS > Web History) on or off, as its own page does."""
        r, txt = self._req("POST", "/applyapp.cgi", urlencode({"action_mode": "apply", "rc_service": "restart_wrs;restart_firewall",
                                                              "bwdpi_wh_enable": "1" if on else "0"}))
        return f"HTTP {r.status} {txt.strip()[:80]}"

    def web_history(self, client, pages=4):
        """Sites a device visited, from the router's Web History (nvram bwdpi_wh_enable=1): [(unix time, domain)], newest first.
        The router returns up to 50 entries per page."""
        out = []
        for page in range(1, pages + 1):
            txt = self._script(f"/getWebHistory.asp?client={client.upper()}&page={page}")
            m = re.search(r"array_temp = (\[.*\]);", txt, re.S)
            rows = json.loads(m.group(1)) if m else []
            for row in rows:
                if not isinstance(row, list): continue
                ts = next((int(v) for v in row if re.fullmatch(r"\d{9,10}", str(v))), None)
                dom = next((v for v in row if isinstance(v, str) and "." in v and not re.fullmatch(r"[0-9A-Fa-f:]{17}|[\d.]+", v)), None)
                if ts and dom: out.append((ts, dom))
            if len(rows) < 50: break
        return out

    def renew(self, action="restart"):
        """Restart the WAN interface: the router drops its lease and asks the ISP for a fresh one (a few seconds offline)."""
        return self.service("restart_wan_if 0")

    def reboot(self):
        try: return self.service("reboot")
        except (OSError, http.client.HTTPException) as e:
            return f"no reply ({e.__class__.__name__}); router may already be restarting"

def session():
    c = load_creds()
    if not c: raise RouterError("no router login saved: run  python router_api.py set-password")
    return Router().login(*c)

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "set-password":
        user = input("Router admin username: ").strip()
        pw = getpass.getpass("Router admin password (hidden): ")
        if not (user and pw): sys.exit("nothing saved")
        try:
            r = Router().login(user, pw, force=True); r.logout()
        except Exception as e:
            sys.exit(f"Not saved: the router refused the login ({e}). Check it in a browser first; the router asks for a CAPTCHA after 2 wrong tries.")
        save_password(pw, user); print("Verified and saved (encrypted).")
    elif cmd == "test":
        r = session(); print("login ok;", r.info(), r.wan_status())
    elif cmd == "renew":
        print(session().renew())
    elif cmd == "reboot":
        print(session().reboot())
    elif cmd == "get" and len(sys.argv) > 2:
        print(json.dumps(session().get(sys.argv[2]), indent=1)[:20000])
    else:
        print(__doc__)
