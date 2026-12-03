# Router Monitor

A small, dependency-free home network monitor for an **ASUS RT-BE86U** router (it also works as a plain gateway
monitor for other routers). It watches the connection every few seconds, records outages together with the router's
own log lines, tries to fix a stuck internet connection automatically, and serves a live dashboard.

![Dashboard](docs/screenshots/dashboard.png)

## What it does

- **Health checks every 5 s:** pings the router and two internet hosts, times the router's web page, and runs a DNS
  query against the router and a public resolver.
- **Failure classification:** each failed check is labelled `ROUTER_DOWN`, `ROUTER_HUNG`, `WAN_DOWN` or `DNS_FAIL`, so
  you can tell a dead router from a dead ISP link.
- **Outage history:** every outage is stored with the surrounding samples and router syslog lines in a permanent
  archive, plus a daily summary for long-term trends.
- **WAN lease watch and auto-fix:** the ISP ignores DHCP renewals now and then. The monitor notices a missed renewal,
  restarts the router's WAN connection, and reboots the router only if that does not help.
- **Alerts:** phone push notifications through [ntfy](https://ntfy.sh) plus a local Windows alert.
- **Traffic:** whole-home internet throughput, and optional per-device internet use from the router's Traffic Analyzer.
- **Devices:** finds devices on the LAN (ping sweep and ARP), shows vendor, Wi-Fi or wired link, latency and open
  services, and lets you name them.
- **Suggestions:** plain-language hints based on the data (for example "router latency was over 30 ms in 199 checks").

## Requirements

- Windows 10 or 11 (the router password is protected with Windows DPAPI, and alerts use Windows features).
- Python 3.10 or newer. No third-party packages.
- An ASUS router with the web admin on port 80. Router syslog should be sent to this PC on UDP port 514
  (router: *System Log > General Log > Remote Log Server*).

## Quick start

```powershell
# 1. Save the router admin login (stored encrypted, readable only by this Windows user)
python router_api.py set-password

# 2. Check it works (read-only)
python router_api.py test

# 3. Run the monitor and open http://127.0.0.1:8080
python monitor.py
```

`start.bat` does step 3 and opens the dashboard. To run it all the time, create a Windows scheduled task that starts
`pythonw.exe -I monitor.py` at logon.

The router locks you out after repeated wrong logins (CAPTCHA after 2, factory reset after 10). If a login is ever
refused, automatic logins stop and `login_blocked.txt` is written until you save the password again.

## Configuration

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `ROUTER_IP` | `192.168.50.1` | Router address |
| `UI_PORT` | `8080` | Dashboard port |
| `LAN` | unset | Set to `1` to make the dashboard reachable (read-only) from other devices on the LAN |
| `WAN_STALE_SECS` | `600` | Seconds without a DHCP renewal before the lease counts as stuck |
| `WAN_LATE_SECS` | `500` | Seconds between renewals that count as a missed renewal |

Everything else (auto-fix on/off, auto-reboot, your plan speeds, ntfy topic) is set from the dashboard's Settings.

## Files

| File | Purpose |
| --- | --- |
| `monitor.py` | Probes, database, background loops, alerts, auto-fix and the dashboard's web server |
| `router_api.py` | Client for the ASUS router's local web API (login, WAN status, traffic, restart, reboot) |
| `index.html` | The dashboard (single page, no build step) |
| `oui/oui.csv` | MAC address vendor lookup |
| `start.bat` | Convenience launcher |

Runtime data (`router.db`, `settings.json`, `router_password.dpapi`, `ntfy_topic.txt`, `run.log`) is created next to
the scripts and is not part of the repository.

## How it fits together

`monitor.py` starts four background threads: the probe loop, a syslog listener (UDP 514), a device scanner and a
traffic collector. They all write to one SQLite file, and a threaded HTTP server reads from it to serve the JSON
endpoints the dashboard polls. Everything that talks to the router's admin API shares one logged-in session, because
the router allows only one session per PC.

## Design notes

Design documents live in the Confluence space *Router Monitor*, including the write-up of the dashboard slow-load fix
(per-device log counts are now computed in one cached pass instead of 74 table scans).

## License

See [LICENSE](LICENSE).
