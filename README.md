# netwatch: catch internet dropouts and log speed

netwatch runs in the background on a Linux PC that's plugged into the router by Ethernet. It does two jobs:

1. **Dropout detection, every 5 seconds.** It pings the router *and* three public servers (Cloudflare, Google, Quad9). That tells you two things:
   - **when** the internet dropped and for how long, to the second
   - **where** the fault was: *router/modem not answering* (home side) vs *router fine but no internet* (ISP / line side)
2. **DNS checks, every 5 seconds.** DNS is how devices turn names like google.com into addresses. When it fails, websites and apps stop loading even though the connection is fine, so to the family it looks exactly like a dropout. netwatch looks up a name three ways (the house's own DNS, public DNS, and this PC's normal lookup) to pinpoint which one is failing.
3. **Quick speed checks, every 5 minutes.** A small 5 MB download, timed after its first 1 MB. It uses a single connection, so it won't match a full speed test exactly, but it catches the connection becoming slow while it's still technically up.
4. **Speed tests, every hour, plus extra ones when something looks wrong.** It records download, upload and ping. When quick checks come back well below normal twice in a row, ping times jump, or packets start getting lost, netwatch runs an extra full test straight away (at most one every 30 minutes and 8 a day), so you get real speed figures during the bad moments. The log shows why each extra test ran.
5. **Modem radio readings, every minute (Nokia FastMile 5G gateways).** If you give netwatch the modem's login, it reads the modem's status page the same way its web page does (read-only) and records 4G and 5G signal strength and quality, which cell tower it's using, when 5G drops out (leaving 4G only), and when the modem restarts. See *Modem radio readings* below.

It builds a single-page **report** (`data/report.html`) with a day-by-day dropout timeline, speed and latency charts, and logs. It also writes **CSV files** you can send to the ISP.

Everything uses the Python standard library. There's nothing to `pip install`.

---

## Install (about 2 minutes)

```bash
# 1. Copy the netwatch folder to the PC, e.g. into your home folder, then:
cd ~/netwatch
chmod +x install.sh uninstall.sh netwatch.py

# 2. Install as a service (starts now and on every boot)
sudo ./install.sh
#    ...or, recommended: also install Ookla's official speed test program
#    (a single file downloaded from install.speedtest.net into /usr/local/bin):
sudo ./install.sh --ookla
```

**Stop the PC from sleeping**, or it can't monitor anything:

```bash
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
```

## Daily use

| What | Command |
|---|---|
| Quick summary | `python3 netwatch.py status` |
| Open the report | `xdg-open data/report.html` (refreshes itself after every speed test) |
| Report for the last 30 days | `python3 netwatch.py report --days 30` |
| Run a speed test now | `python3 netwatch.py speedtest` |
| Live log | `journalctl -u netwatch -f` |
| Stop / start | `sudo systemctl stop netwatch` / `sudo systemctl start netwatch` |
| Remove | `sudo ./uninstall.sh` (keeps your data) |

## Reading the results

- **Red blocks (Internet down, router OK):** the PC could reach the modem/router, but nothing past it. That points to the ISP, the line, or the modem's connection to the ISP. This is the evidence to send the ISP.
- **Orange blocks (Router/modem not answering):** the PC couldn't even reach the router. Look at the router (rebooting, overheating, firmware), the Ethernet cable/port, or this PC.
- **Purple blocks (Home DNS failing):** the connection was up, but the house's DNS server (usually the router, sometimes the ISP's) stopped answering. Public DNS still worked. Websites would have failed to load. The usual fix is to set the router's DNS servers to `1.1.1.1` and `8.8.8.8`, or to replace an old router.
- **Dark purple (DNS failing everywhere):** even public DNS failed while pings worked. That's rarer and usually points at the ISP.
- **Light blue-grey (This PC's DNS only):** only this monitoring PC's own lookups failed (for example Tailscale's resolver). The family's devices weren't affected, so it isn't counted as downtime.
- **Grey:** not monitored (PC off or asleep). It's *not* counted as downtime.
- **Speed dips at the same time every evening** usually mean congestion (ISP or local area), not dropouts.
- **Wired is clean but people still complain:** this PC is on Ethernet, so it doesn't see Wi-Fi problems. If the report shows no dropouts while people on Wi-Fi are losing connection, the problem is the Wi-Fi (router placement, interference, needs a mesh/extender) rather than the internet service.

## Settings (`config.ini`)

After editing, restart: `sudo systemctl restart netwatch`

- `ping_interval_seconds`: how often to check (default 5).
- `outage_after_failed_rounds`: how many failed checks in a row count as a dropout (default 2, i.e. 10 seconds).
- `speedtest_interval_minutes`: default 60. Speed tests don't catch dropouts (the 5-second checks do). They max out the line for ~20 seconds each, so testing too often can itself disrupt video calls, and Ookla rate-limits frequent testing. When that happens netwatch marks the test as *skipped* and waits 2, 4, then 8 hours before trying again. **Each test downloads/uploads a lot of data (roughly 100–500 MB on fast plans).** On a capped or mobile/satellite plan, set it to 120 or more. 30-minute tests on a 100 Mbps plan can add up to a few hundred GB a month.
- `speedtest_method`:
  - `ookla`: Speedtest.net's official CLI. Most accurate, and it's what ISPs recognise.
  - `speedtest-cli`: the older Python client (`sudo apt install speedtest-cli`).
  - `cloudflare`: built-in, nothing to install. Cloudflare may rate-limit automated tests
    (failed tests showing HTTP 429); if that keeps happening, install Ookla. Single-stream, so on very fast plans (500 Mbps+) it may read a little low.
  - `auto` (default): uses the first one available, in that order.
- `quick_check_minutes` / `quick_check_url`: the small timed download between speed tests (default 5 MB every 5 minutes, about 1.5 GB a day). If Cloudflare ever rate-limits it, netwatch pauses quick checks for an hour.
- `triggered_tests` and the `trigger_*` settings: when extra speed tests run. Defaults: two quick checks in a row below 40% of their usual result, ping more than double normal (and at least 30 ms higher), or 5% packet loss over 2 minutes. At least 30 minutes apart, 8 a day at most. "Normal" is the median of the last 24 hours, so on a fresh install the slow-speed and high-ping triggers start after about an hour of history.
- `keep_days`: raw data retention (default 180 days).

## Files

```
netwatch.py      the program (monitor, status, report, speedtest)
config.ini       settings
install.sh       sets up the systemd service
uninstall.sh     removes the service
data/            database, report.html, outages.csv, speedtests.csv
```

## Modem radio readings (Nokia FastMile)

1. Copy the example file and fill in the modem's web login (the same one you use at http://192.168.1.254):
   ```bash
   cp config.local.ini.example config.local.ini
   chmod 600 config.local.ini
   nano config.local.ini        # set modem_username and modem_password
   sudo systemctl restart netwatch
   journalctl -u netwatch -n 20 --no-pager | grep Modem
   ```
2. You should see `Modem readings OK: 4G … 5G …`. The report gains a **Modem radio** section, and modem events (5G drops, cell changes, restarts) appear in the problem log.

How it behaves:
- **Read-only.** It only reads the status pages; it never changes a setting.
- **The password is never sent.** Like the modem's own web page, it sends SHA-256 hashes of it combined with a one-time code from the modem.
- **No lockouts.** If the modem rejects the login, netwatch stops trying for 6 hours and logs a warning, instead of retrying and getting the account locked. Fix the details and restart netwatch to try again.
- It keeps one session open and logs out when netwatch stops. If you use the modem's web page at the same time, one of you may occasionally be logged out; netwatch just logs back in (at most once every 2 minutes).

## Settings for just this server: `config.local.ini`

`config.ini` is part of the repository. For this server's own changes, and for anything secret like the modem password, create `config.local.ini` next to it (start from `config.local.ini.example`). Anything in it overrides `config.ini`, and git ignores it, so `git pull` never complains about local changes and secrets never get committed. Keep it private with `chmod 600 config.local.ini`. netwatch warns at startup if other users can read it.

## Viewing the report from another computer (optional)

```bash
cd ~/netwatch/data && python3 -m http.server 8080
# then browse to http://<that-PC's-IP>:8080/report.html from another device on the home network
```
