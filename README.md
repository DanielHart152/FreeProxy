# Free Proxy Automator

Local web app that pulls free proxies from **every fetchable public source** (APIs, HTML list sites, GitHub raw lists),
deduplicates them, tests each one for liveness / latency / anonymity / HTTPS support, geolocates the live ones,
and shows everything in a dashboard with filters and TXT / JSON / CSV export. Can re-run itself on a schedule.

## Run

```
run.bat
```
or manually:
```
pip install -r requirements.txt
python app.py
```
Then open http://127.0.0.1:8765

**Run unattended:** double-click `install_task.bat` once. It registers a logon task named *FreeProxyAutomator* that starts the
app hidden (output goes to `server.log`) and starts it right away; `uninstall_task.bat` removes it. With auto-run enabled the
pool is refreshed every N minutes, the reliability history keeps growing across reboots, and a gateway that was running when
the app stopped comes back on the next start.

**Tests:** `pip install -r requirements-dev.txt` then `python -m pytest tests -q` (parsers, handshake probes against local
fake proxies, database rules, and the gateway's HTTP and SOCKS5 listeners end to end).

## How it works

| Step | What happens |
|---|---|
| Fetch | All enabled sources in `sources.py` are downloaded concurrently (≈20 s for 180+ sources). Each has a parser: plain text, JSON, the free-proxy-list.net table, base64-obfuscated sites (advanced.name, proxy-list.org, free-proxy.cz), or a loose HTML scanner. Results are merged by `(ip, port, protocol)` and stored in SQLite with the list of sources that mention them. |
| Pre-filter | Stage 1: a bare TCP connect on every unique ip:port at ~1500 concurrency (about 600 probes/s); closed ports are marked dead in one pass. Stage 2: a raw protocol handshake on the open ports (SOCKS5 hello, SOCKS4 connect, or CONNECT + fetch of a known page for HTTP); anything that does not speak its protocol is rejected. Together they turn ~850k candidates into a few thousand real proxies in about 20 minutes, so "Max proxies to check" can stay at 0 (everything). |
| Check | The survivors (plus every proxy that was live last time) are tested through a proxy judge (`azenv.net` and friends, probed at start). Each test records latency, exit IP, anonymity (elite / anonymous / transparent, by comparing against your real IP and looking for `Via` / `X-Forwarded-For` headers), and optionally whether HTTPS `CONNECT` works. |
| Geolocate | Alive IPs are batch-resolved via ip-api.com (country, city, ISP), rate-limited to the free tier. |
| Stability | Free proxies swing under load minute to minute, so a quarter of the live set would flip every run. Three things keep the list steadier: every candidate is tried through every judge (a judge that a proxy cannot reach is not reported as a dead proxy), the judge order for a given proxy is fixed across runs (CRC of ip:port, not Python's per-process hash), and a proxy that passed last run but only *timed out* this run is kept as **degraded** (clock icon) for one more run. A second failure in a row, or anything other than a timeout, marks it dead. The history table always records the real result, so uptime figures are not inflated. |
| Source pruning | After every full run each fetched source's parsed count and live contribution are recorded. A source that produced no live proxy (or failed to fetch) in each of the last 5 fetches is switched off automatically (clock badge on the Sources page), retried after 24 hours, and can be re-enabled by ticking it. Setting: *Source pruning*. |
| History | Every check of a proxy that is or was live is kept for 7 days in the `checks` table. After each run the 24-hour uptime, the start of the current uninterrupted live streak and a **reliable** flag (live now, 3+ checks in 24h, 90%+ uptime, up for 20h+) are recomputed. The Proxies page has a *Reliable 24h* filter and column, the drawer shows a check-history strip, and `live_reliable_24h.txt` is exported. |
| Prune | Proxies that fail N consecutive checks are deleted so the database does not grow forever. |
| Schedule | "Auto-run every N min" repeats Fetch + Check unattended. |

## Files

- `app.py` – FastAPI backend, job runner, scheduler, REST API
- `sources.py` – source registry (~180 URLs) and parsers
- `fetcher.py` – concurrent downloader / merger
- `checker.py` – proxy tester (aiohttp + aiohttp-socks), TCP/handshake probes
- `worker.py` / `runner.py` – the three check stages run in parallel worker processes (8 by default); the server itself stays on the selector event loop and never does mass probing
- `gateway.py` – local rotating proxy gateway (HTTP listener + SOCKS5 listener)
- `start_hidden.vbs` / `run_server.bat` / `install_task.bat` / `uninstall_task.bat` – unattended start at logon
- `tests/` – pytest suite
- `private.py` – account providers (Webshare)
- `geo.py` – ip-api.com batch geolocation
- `db.py` – SQLite schema and queries (`proxies.db`)
- `static/index.html` – the dashboard (Overview with charts, Proxies workbench, Sources health, Tools, Activity, Settings; dark/light)
- `settings.json` – persisted settings (created on first change)
- `free_proxy_providers.md` – research notes: every provider found, including ones that cannot be scraped (JS-only pages, Cloudflare, paid trials)

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/state` | job status, stats, settings, recent log |
| `POST /api/run {"kind":"fetch"|"check"|"full"}` | start a job |
| `POST /api/stop` | stop the running job |
| `GET /api/proxies?alive=1&protocol=socks5&anonymity=elite&https=1&country=US&max_latency=2000&sort=latency_ms&page=1` | query |
| `GET /api/export?format=txt|json|csv&protocol=&https=1&anonymity=&max_latency=` | download (txt lines are `protocol://ip:port`) |
| `GET /api/sources` · `POST /api/sources/toggle` · `POST /api/sources/toggle_group` | source health and enable/disable |
| `POST /api/settings` | concurrency, timeout, max_check, https_check, geo, auto-run |
| `POST /api/test_one {"ip","port","protocol"}` | re-test one proxy |
| `GET /api/proxy?ip=&port=&protocol=` | every stored property of one proxy |
| `GET /api/random?protocol=socks5&country=US&https=1&max_latency=2000&n=5&format=txt` | random live proxies for scripts |
| `POST /api/check_custom {"text":"<one proxy per line>","protocol":"auto","save":true}` | test your own pasted list right now |

## Proxy properties

Each proxy row stores: protocol, ip, port · latency_ms · anonymity (elite / anonymous / transparent) · https_ok (CONNECT tunnel works) ·
exit_ip (the IP the target sees, can differ from the proxy IP) · country_code, country, city, isp, asn, timezone ·
hosting (1 = datacenter, 0 = residential) and mobile flags · sources (every list that mentioned it) and source_count · score (check priority) ·
first_seen, last_seen (last time a source still listed it), last_checked · check_count, ok_count, uptime % and consecutive fail_count ·
last error and the judge used. Click ⓘ on any row to see all of them; CSV/JSON export includes them.

## Tools tab

- **Local rotating gateway** – start a plain HTTP proxy on `127.0.0.1:<port>` (default 8899) plus a SOCKS5 listener on
  `socks_port` (default 8898, 0 disables; username/password auth when credentials are set). Every connection is tunnelled through a
  live proxy (HTTP, SOCKS4 or SOCKS5 upstream; HTTP and HTTPS clients). Selection is weighted by each proxy's success rate
  (in this gateway plus history stored in the database), tunnels that open but deliver nothing count as failures, failed
  upstreams are benched, and a health loop re-verifies pool members every minute. Filters: protocol, country, HTTPS-capable,
  reliable-only, max latency, sticky seconds. *Share on LAN* binds to 0.0.0.0 with optional username/password (HTTP 407 otherwise). Use it as
  `curl -x http://127.0.0.1:8899 https://api.ipify.org`, `curl -x socks5h://127.0.0.1:8898 ...`, or `proxies={"http":..., "https":...}` in Python.
  Once started, the gateway restarts automatically with the app.
- **Check a target site** – fetch any URL through N random live proxies (or your selection) and see status code, time, size and page title.
- **Speed test** – ~1 MB download through a proxy (drawer "measure" button, or bulk "Speed test" on a selection); stored as `speed_kbps`.
- **Automatic exports** – after every check run, live proxies are written to the export directory (`exports/` by default):
  `live_all.txt`, `live_http.txt`, `live_socks4.txt`, `live_socks5.txt`, `live_https_capable.txt`, `live_elite_fast.txt`, `live.json`, `proxychains.conf`.
- **Content verification** – every live proxy must fetch a tiny known page (`msftconnecttest.com/connecttest.txt`) verbatim. "Echo" honeypots
  that answer every URL with their own page (they look like a proxy judge and fool naive checkers) are marked `fake proxy` and dead.
  Verified proxies show a ✓ shield. The HTTPS test verifies the target certificate, so a TLS-intercepting proxy cannot pass it.


- **Test your own list** – paste `ip:port` or `socks5://ip:port` lines and get live results immediately (optionally saved to the DB).
- **Random live proxy** – pick N proxies by protocol / country / HTTPS / latency, with the equivalent API URL for scripts.
- **Copy** – click any proxy address to copy `protocol://ip:port`; the ⧉ button copies bare `ip:port`; "Copy visible" copies the whole page; the detail dialog copies the full JSON.

## Notes

- **Why worker processes?** On Windows / CPython 3.10 the default Proactor event loop corrupted the heap under hundreds of thousands of cancelled connection attempts (random attribute errors, then a hard crash). The server therefore runs on the selector loop and all probing happens in short-lived worker processes, each with at most 200 sockets. A worker crash only costs that chunk; the server keeps running. Probe sockets are closed with `SO_LINGER=0` so they do not sit in TIME_WAIT (Windows has only 16k ephemeral ports).

- Bulk-dump repos (Tsprnay, SevenworksDev, MuRongPIG, ErcinDedeoglu…) contribute 400k+ mostly dead entries. They stay enabled, but
  the *Max proxies to check per run* setting (default 40 000) plus prioritisation means each run tests the most promising
  candidates first. Set it to 0 to test everything (roughly an hour per full pass at concurrency 400).
- Adding a source is one line in `sources.py`. Sources that fail show their error on the Sources tab.
- **Meta sources** (`META_SOURCES` in `sources.py`, currently the gfpcom `sources/*.txt` files) are lists of *other* proxy-list URLs. Every fetch expands them: each URL that is not already a known source becomes a *Discovered* source (persisted in `discovered.json`, can be disabled like any other). GitHub URL variants are normalised so the same file is never fetched twice.
- Public proxies are run by strangers: never send credentials or personal data through them.
