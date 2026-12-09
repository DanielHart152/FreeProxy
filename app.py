"""Free Proxy Automator - FastAPI backend + job runner + scheduler."""
import os
# Use the pure-Python implementations of aiohttp and its helper libraries (multidict, yarl, frozenlist, propcache).
# With their C extensions enabled, this long-running server intermittently corrupted the heap under concurrent
# fetching on Windows / CPython 3.10 (builtins and attributes resolving to unrelated objects, then a hard crash);
# it died within 4 fetch runs in repeated stress tests and survived 8+ with pure Python. The speed difference is
# irrelevant at this load. Must be set before aiohttp is imported.
for _v in ("AIOHTTP_NO_EXTENSIONS", "MULTIDICT_NO_EXTENSIONS", "YARL_NO_EXTENSIONS", "FROZENLIST_NO_EXTENSIONS", "PROPCACHE_NO_EXTENSIONS"):
    os.environ.setdefault(_v, "1")
import asyncio
import sys
if sys.platform == "win32":
    # The Proactor loop corrupted the heap under mass cancelled connects; the selector loop is safe. It caps a
    # process at ~250 sockets, which is fine for the server because all mass probing runs in worker processes.
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
import base64
import csv
import io
import json
import secrets
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import db
from checker import check_many, check_one, get_own_ip, probe_judges, speed_test, target_check
from runner import run_stage
from gateway import GATEWAY
from fetcher import fetch_all, expand_meta
from geo import geolocate
from private import fetch_webshare
from sources import SOURCES, META_SOURCES, parse_text_auth, norm_proto

ROOT = Path(__file__).parent
SETTINGS_PATH = db.DATA_DIR / "settings.json"
DEFAULT_SETTINGS = {
    "concurrency": 400, "timeout": 8, "https_check": True, "geo": True, "max_check": 0,
    "prefilter": True, "prefilter_concurrency": 1500, "prefilter_timeout": 2.5,
    "prune_after_fails": 3, "auto_enabled": False, "auto_interval_min": 30, "fetch_timeout": 30,
    "disabled_sources": [], "webshare_api_key": "", "export_dir": "exports",
    "auto_disable_sources": True, "source_min_runs": 5, "auto_disabled": {},
    "gateway": {"port": 8899, "socks_port": 8898, "autostart": False, "bind": "127.0.0.1", "auth_user": "", "auth_pass": "", "protocol": "", "country": "", "https_only": True,
                "reliable_only": False, "max_latency": 3000, "sticky_sec": 0, "retries": 3, "timeout": 10, "health_interval": 60},
}
VERIFIED_PREFIXES = ("ProxyScrape", "Geonode", "Proxifly", "monosans", "jetkai", "iplocate", "roosterkid", "ShiftyTR",
                     "spys.me", "free-proxy-list.net", "sslproxies", "us-proxy", "socks-proxy", "advanced.name", "DataBay",
                     "dinoz0rg", "elliottophellia", "Skillter", "sunny9577", "vakhov", "zloi-user", "proxyscrape mirror",
                     "proxifly mirror", "TheSpeedX", "hookzof", "clarketm", "prxchk", "rdavydov", "im-razvan", "Zaeem20",
                     "opsxcq", "OpenProxyList", "ProxySpace", "KangProxy", "ObcbO", "gitrecon1455", "Vann-Dev")
VERIFIED_NAMES = {s["name"] for s in SOURCES if s["name"].startswith(VERIFIED_PREFIXES)}


def load_settings():
    s = dict(DEFAULT_SETTINGS)
    if SETTINGS_PATH.exists():
        try:
            s.update(json.loads(SETTINGS_PATH.read_text()))
        except Exception:
            pass
    return s


def save_settings(s):
    SETTINGS_PATH.write_text(json.dumps(s, indent=2))


SETTINGS = load_settings()
app = FastAPI(title="Free Proxy Automator")

# Hosted deployments: set APP_PASSWORD to put the whole app behind HTTP Basic auth (user APP_USER, default "admin").
APP_USER = os.environ.get("APP_USER", "admin")
APP_PASSWORD = os.environ.get("APP_PASSWORD", "")


@app.middleware("http")
async def _basic_auth(request, call_next):
    if APP_PASSWORD and request.url.path != "/healthz":
        try:
            scheme, _, cred = request.headers.get("authorization", "").partition(" ")
            user, _, pw = base64.b64decode(cred).decode("utf-8").partition(":")
            ok = scheme.lower() == "basic" and secrets.compare_digest(user.encode(), APP_USER.encode()) \
                and secrets.compare_digest(pw.encode(), APP_PASSWORD.encode())
        except Exception:
            ok = False
        if not ok:
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Free Proxy Automator"'})
    return await call_next(request)


@app.get("/healthz")
def healthz():
    return {"ok": True}


DISCOVERED_PATH = db.DATA_DIR / "discovered.json"
DISCOVERED = []          # sources found inside meta sources (persisted so they show after restart)
if DISCOVERED_PATH.exists():
    try:
        DISCOVERED = json.loads(DISCOVERED_PATH.read_text())
    except Exception:
        DISCOVERED = []


def all_sources():
    return SOURCES + DISCOVERED


JUDGE_CACHE = {"t": 0, "judges": []}


async def get_judges(max_age=600):
    """Probe judges in parallel, cached for 10 minutes so ad-hoc tests start instantly."""
    if time.time() - JUDGE_CACHE["t"] < max_age and JUDGE_CACHE["judges"]:
        return JUDGE_CACHE["judges"]
    js = await probe_judges()
    if js:
        JUDGE_CACHE.update(t=time.time(), judges=js)
    return js


class Job:
    def __init__(self):
        self.task = None
        self.stop_event = asyncio.Event()
        self.state = {"running": False, "kind": None, "phase": "idle", "done": 0, "total": 0, "alive": 0,
                      "started": None, "message": "", "own_ip": None, "judges": [], "next_auto": None}
        self.log = deque(maxlen=400)

    def logline(self, msg):
        self.log.append({"t": time.time(), "msg": msg})

    def set(self, **kw):
        self.state.update(kw)


JOB = Job()


async def step_fetch():
    started = time.time()
    JOB.set(phase="fetching", done=0, total=0, alive=0, message="Expanding source lists…")
    global DISCOVERED
    found, report = await expand_meta(META_SOURCES, SOURCES, SETTINGS["fetch_timeout"])
    if found or not DISCOVERED:
        known = {d["id"] for d in DISCOVERED}
        DISCOVERED = DISCOVERED + [d for d in found if d["id"] not in known]
        DISCOVERED_PATH.write_text(json.dumps(DISCOVERED, indent=1))
    for r in report:
        JOB.logline(f"Meta {r['name']}: " + (f"error {r['error']}" if r["error"] else f"{r['count']} list URLs, {r.get('new', 0)} new"))
    db.save_source_stats([{"id": "meta_" + r["name"].replace(" ", "_"), "name": r["name"], "url": next(m["url"] for m in META_SOURCES if m["name"] == r["name"]),
                           "group": "meta", "protocol": "mixed", "count": r["count"], "error": r["error"], "ms": 0} for r in report])
    srcs = enabled_sources()
    JOB.set(total=len(srcs), message="Fetching sources…")

    def prog(done, total, name, count, err):
        JOB.set(done=done, total=total, message=f"{name}: {'ERR ' + err if err else str(count) + ' proxies'}")

    results, merged = await fetch_all(srcs, concurrency=25, timeout=SETTINGS["fetch_timeout"], progress=prog)
    db.save_source_stats(results)
    JOB.last_fetch_results = results
    JOB.set(message=f"Merging {len(merged):,} unique candidates into database…")
    new = await asyncio.to_thread(db.upsert_candidates, merged, VERIFIED_NAMES)
    ok = sum(1 for r in results if not r["error"])
    skipped = getattr(db.upsert_candidates, "last_skipped", 0)
    JOB.logline(f"Fetch: {ok}/{len(results)} sources OK, {len(merged):,} unique candidates, {new:,} new, "
                f"{skipped:,} skipped as recently proven dead ({time.time() - started:.0f}s)")
    # account-based providers (authenticated proxies)
    key = (SETTINGS.get("webshare_api_key") or "").strip()
    if key:
        JOB.set(message="Fetching Webshare account proxies…")
        entries, err = await fetch_webshare(key, SETTINGS["fetch_timeout"])
        db.save_source_stats([{"id": "webshare", "name": "Webshare (account)", "url": "https://proxy.webshare.io/api/v2/proxy/list/",
                               "group": "account", "protocol": "mixed", "count": len(entries) // 2, "error": err, "ms": 0}])
        if err:
            JOB.logline(f"Webshare: {err}")
        else:
            n = await asyncio.to_thread(db.add_private, entries, "Webshare (account)")
            JOB.logline(f"Webshare: {n // 2} authenticated proxies (HTTP + SOCKS5) from your account")
    return len(merged), new


async def step_check():
    started = time.time()
    JOB.set(phase="preparing", message="Detecting own IP and judges…")
    own_ip = await get_own_ip()
    judges = await get_judges(max_age=0)
    JOB.set(own_ip=own_ip, judges=[j["url"] for j in judges])
    if not judges:
        JOB.logline("No proxy judge reachable - cannot check proxies")
        return 0, 0
    rows = await asyncio.to_thread(db.candidates_for_check, SETTINGS["max_check"])
    cands = [{"ip": c[0], "port": c[1], "protocol": c[2], "username": c[3], "password": c[4], "alive": int(bool(c[5]))} for c in rows]
    stopped = lambda: JOB.stop_event.is_set()  # noqa

    if SETTINGS.get("prefilter") and len(cands) > 2000:
        # ---- stage 1: TCP connect on every unique ip:port (previously-live proxies skip straight to the full check)
        t1 = time.time()
        keep = [c for c in cands if c["alive"]]
        rest = [c for c in cands if not c["alive"]]
        pairs = [{"ip": ip, "port": port} for ip, port in {(c["ip"], c["port"]) for c in rest}]
        JOB.set(phase="prefiltering", done=0, total=len(pairs), alive=0, message=f"TCP pre-filter: probing {len(pairs):,} unique ip:port")
        JOB.logline(f"Pre-filter started: {len(pairs):,} unique ip:port from {len(rest):,} candidates ({len(keep):,} live ones skip it)")
        open_set, closed_n = set(), 0

        def on_tcp(batch):
            nonlocal closed_n
            closed = [(r["ip"], r["port"]) for r in batch if not r["open"]]
            open_set.update((r["ip"], r["port"]) for r in batch if r["open"])
            closed_n += len(closed)
            if closed:
                db.mark_tcp_dead(closed)
            JOB.set(alive=len(open_set))

        await run_stage("tcp", pairs, int(SETTINGS["prefilter_concurrency"]), float(SETTINGS["prefilter_timeout"]),
                        progress=lambda d, t: JOB.set(done=d, total=t, message=f"TCP pre-filter {d:,}/{t:,} — {len(open_set):,} ports open"),
                        on_results=on_tcp, stop_event=JOB.stop_event)
        if run_stage.last_errors:
            JOB.logline("Pre-filter worker problems: " + "; ".join(run_stage.last_errors[:3]))
        rest = [c for c in rest if (c["ip"], c["port"]) in open_set]
        JOB.logline(f"Pre-filter done: {len(open_set):,} open, {closed_n:,} closed ({time.time() - t1:.0f}s, {run_stage.last_procs} workers); "
                    f"{len(rest):,} protocol candidates go to the handshake probe")
        if stopped():
            return 0, 0

        # ---- stage 2: raw protocol handshake on the open ports
        t2 = time.time()
        JOB.set(phase="probing", done=0, total=len(rest), alive=0, message=f"Protocol handshake: probing {len(rest):,} candidates")
        passing, failed_n = [], 0

        def on_proto(batch):
            nonlocal failed_n
            bad = [r for r in batch if not r["ok"]]
            passing.extend(r for r in batch if r["ok"])
            failed_n += len(bad)
            if bad:
                db.mark_proto_dead([(r["ip"], r["port"], r["protocol"]) for r in bad])
            JOB.set(alive=len(passing))

        await run_stage("proto", rest, int(SETTINGS["prefilter_concurrency"]) // 2, max(3.0, float(SETTINGS["prefilter_timeout"]) * 2),
                        progress=lambda d, t: JOB.set(done=d, total=t, message=f"Protocol handshake {d:,}/{t:,} — {len(passing):,} speak their protocol"),
                        on_results=on_proto, stop_event=JOB.stop_event)
        if run_stage.last_errors:
            JOB.logline("Handshake worker problems: " + "; ".join(run_stage.last_errors[:3]))
        cands = keep + [{k: r.get(k) for k in ("ip", "port", "protocol", "username", "password", "alive")} for r in passing]
        JOB.logline(f"Handshake done: {len(passing):,} real proxies, {failed_n:,} rejected ({time.time() - t2:.0f}s); "
                    f"{len(cands):,} candidates go to the full check")
        if stopped():
            return 0, 0

    # ---- stage 3: full check (judge, anonymity, content verification, HTTPS)
    t_check = time.time()
    JOB.set(phase="checking", done=0, total=len(cands), alive=0, message=f"Checking {len(cands):,} proxies with {len(judges)} judges (own IP {own_ip})")
    JOB.logline(f"Check started: {len(cands):,} candidates, concurrency {SETTINGS['concurrency']}, timeout {SETTINGS['timeout']}s")
    alive_n = 0

    graced_n = 0

    def on_check(batch):
        nonlocal alive_n, graced_n
        alive_n += sum(1 for r in batch if r.get("alive"))
        db.save_check_results(batch)
        graced_n += getattr(db.save_check_results, "last_graced", 0)
        JOB.set(alive=alive_n)

    done, _ = await run_stage("check", cands, int(SETTINGS["concurrency"]), float(SETTINGS["timeout"]),
                              extra={"judges": judges, "own_ip": own_ip, "https_check": bool(SETTINGS["https_check"])},
                              progress=lambda d, t: JOB.set(done=d, total=t, message=f"Checked {d:,}/{t:,} — {alive_n:,} alive"),
                              on_results=on_check, stop_event=JOB.stop_event)
    if run_stage.last_errors:
        JOB.logline("Check worker problems: " + "; ".join(run_stage.last_errors[:3]))
    alive = alive_n + graced_n
    JOB.logline(f"Full check finished: {done:,} checked, {alive_n:,} alive"
                + (f" + {graced_n:,} kept as degraded (timed out once after passing last run)" if graced_n else "")
                + f" ({time.time() - t_check:.0f}s; whole pass {time.time() - started:.0f}s)")
    if SETTINGS["geo"] and not stopped():
        ips = await asyncio.to_thread(db.alive_ips_missing_geo)
        if ips:
            JOB.set(phase="geolocating", done=0, total=len(ips), message=f"Geolocating {len(ips):,} alive IPs…")
            await geolocate(ips, db.apply_geo, progress=lambda d, t: JOB.set(done=d, total=t), stop_event=JOB.stop_event)
            JOB.logline(f"Geolocated {len(ips):,} IPs")
    rel = await asyncio.to_thread(db.update_reliability)
    JOB.logline(f"Reliability updated: {rel:,} proxies reliable over the last 24h")
    if JOB.state.get("kind") == "full" and getattr(JOB, "last_fetch_results", None):
        try:
            off = await asyncio.to_thread(evaluate_sources, JOB.last_fetch_results)
            JOB.logline(f"Source yield recorded for {len(JOB.last_fetch_results)} sources; {len(off)} switched off")
            if off:
                JOB.logline(f"Auto-disabled {len(off)} sources with no live yield: " + ", ".join(off[:6]) + (" …" if len(off) > 6 else ""))
        except Exception as e:  # noqa
            JOB.logline(f"Source evaluation failed: {e}")
        JOB.last_fetch_results = None
    pruned = db.prune_dead(SETTINGS["prune_after_fails"])
    if pruned:
        JOB.logline(f"Pruned {pruned:,} proxies dead for {SETTINGS['prune_after_fails']}+ consecutive checks")
    try:
        n_files = await asyncio.to_thread(write_exports)
        if n_files:
            JOB.logline(f"Exported live proxies to {export_dir()} ({n_files} files)")
    except Exception as e:  # noqa
        JOB.logline(f"Export failed: {e}")
    return done, alive


def export_dir():
    d = (SETTINGS.get("export_dir") or "").strip()
    if not d:
        return None
    p = Path(d)
    return p if p.is_absolute() else db.DATA_DIR / p


def write_exports():
    """Write live proxies to plain-text files after every check run (for scripts and other tools)."""
    d = export_dir()
    if not d:
        return 0
    d.mkdir(parents=True, exist_ok=True)
    rows = db.export_rows()
    line = lambda r: f"{r['protocol']}://{proxy_auth(r)}{r['ip']}:{r['port']}"
    files = {
        "live_all.txt": [line(r) for r in rows],
        "live_http.txt": [line(r) for r in rows if r["protocol"] == "http"],
        "live_socks4.txt": [line(r) for r in rows if r["protocol"] == "socks4"],
        "live_socks5.txt": [line(r) for r in rows if r["protocol"] == "socks5"],
        "live_https_capable.txt": [line(r) for r in rows if r["https_ok"]],
        "live_elite_fast.txt": [line(r) for r in rows if r["anonymity"] == "elite" and (r["latency_ms"] or 9e9) < 2000],
        "live_reliable_24h.txt": [line(r) for r in rows if r.get("reliable")],
    }
    for name, lines in files.items():
        (d / name).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    slim = [{k: r[k] for k in ("protocol", "ip", "port", "latency_ms", "anonymity", "https_ok", "country_code", "country", "city",
                                 "isp", "asn", "hosting", "speed_kbps", "last_checked", "username", "password",
                                 "uptime_24h", "checks_24h", "alive_since", "reliable")} for r in rows]
    (d / "live.json").write_text(json.dumps(slim, indent=1), encoding="utf-8")
    (d / "proxychains.conf").write_text("strict_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n[ProxyList]\n" +
                                        "\n".join(f"{r['protocol']} {r['ip']} {r['port']}" + (f" {r['username']} {r['password'] or ''}" if r.get("username") else "")
                                                  for r in rows if r["protocol"] in ("http", "socks4", "socks5")) + "\n", encoding="utf-8")
    return len(files) + 2


async def run_pipeline(kind):
    started = time.time()
    JOB.stop_event.clear()
    JOB.set(running=True, kind=kind, started=started, done=0, total=0, alive=0)
    fetched = new = checked = alive = 0
    try:
        if kind in ("fetch", "full"):
            fetched, new = await step_fetch()
        if kind in ("check", "full") and not JOB.stop_event.is_set():
            checked, alive = await step_check()
        note = "stopped by user" if JOB.stop_event.is_set() else ""
        db.record_run(kind, started, fetched, new, checked, alive, note)
        JOB.set(phase="idle", message=f"Done ({kind}) in {time.time() - started:.0f}s" + (" — stopped" if note else ""))
    except asyncio.CancelledError:
        db.record_run(kind, started, fetched, new, checked, alive, "cancelled")
        JOB.set(phase="idle", message="Cancelled")
        JOB.logline("Job cancelled")
    except Exception as e:  # noqa
        import traceback
        traceback.print_exc()
        db.record_run(kind, started, fetched, new, checked, alive, f"error: {type(e).__name__}: {str(e)[:150]}")
        JOB.set(phase="idle", message=f"Error: {e}")
        JOB.logline(f"Job error: {type(e).__name__}: {e}")
    finally:
        JOB.set(running=False, kind=None)


AUTO_OFF_RETRY_SEC = 24 * 3600


def auto_disabled_ids():
    """Sources switched off automatically; entries expire after 24h so the source is fetched again and
    re-evaluated from a clean yield history."""
    ad = SETTINGS.get("auto_disabled") or {}
    now = time.time()
    expired = [k for k, v in ad.items() if now - float(v.get("since", 0)) > AUTO_OFF_RETRY_SEC]
    if expired:
        for k in expired:
            ad.pop(k, None)
        db.clear_source_yield(expired)
        SETTINGS["auto_disabled"] = ad
        save_settings(SETTINGS)
    return set(ad)


def enabled_sources():
    dis = set(SETTINGS.get("disabled_sources", [])) | auto_disabled_ids()
    return [s for s in all_sources() if s["id"] not in dis]


def evaluate_sources(fetch_results):
    """After a full run: record each fetched source's parsed count and live contribution, then switch off
    sources that produced no live proxy (or failed to fetch) in each of the last `source_min_runs` fetches."""
    contrib = db.source_alive_contrib()
    names = {s["id"]: s["name"] for s in all_sources()}
    rows = [(r["id"], 0 if r["error"] else (r["count"] or 0), contrib.get(names.get(r["id"], r["name"]), 0)) for r in fetch_results]
    db.record_source_yield(rows)
    if not SETTINGS.get("auto_disable_sources"):
        return []
    n = max(2, int(SETTINGS.get("source_min_runs", 5)))
    hist = db.source_yield_history(n)
    ad = SETTINGS.get("auto_disabled") or {}
    off = []
    for sid, runs in hist.items():
        if sid in ad or sid not in names:
            continue
        last = runs[:n]
        if all(live == 0 for _, live in last):
            reason = "fetch failed" if all(p == 0 for p, _ in last) else "no live proxies"
            ad[sid] = {"since": time.time(), "reason": f"{reason} in the last {n} fetches", "runs": n}
            off.append(names[sid])
    if off:
        SETTINGS["auto_disabled"] = ad
        save_settings(SETTINGS)
    return off


def start_job(kind):
    if JOB.task and not JOB.task.done():
        raise HTTPException(409, "A job is already running")
    JOB.task = asyncio.create_task(run_pipeline(kind))


async def scheduler():
    while True:
        await asyncio.sleep(15)
        if not SETTINGS.get("auto_enabled"):
            JOB.set(next_auto=None)
            continue
        interval = max(5, int(SETTINGS.get("auto_interval_min", 30))) * 60
        last = LAST_AUTO["t"]
        nxt = last + interval
        JOB.set(next_auto=nxt)
        if time.time() >= nxt and not (JOB.task and not JOB.task.done()):
            LAST_AUTO["t"] = time.time()
            JOB.logline("Scheduler: starting automatic full run")
            start_job("full")


LAST_AUTO = {"t": (db.last_run_finished() or 0) if SETTINGS.get("auto_enabled") else time.time()}


@app.on_event("startup")
async def _startup():
    loop = asyncio.get_running_loop()

    def quiet(loop_, ctx):
        exc = ctx.get("exception")
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)) and "_call_connection_lost" in str(ctx.get("handle", "")):
            return          # Windows Proactor noise when a probed peer resets the socket
        loop_.default_exception_handler(ctx)

    loop.set_exception_handler(quiet)
    asyncio.create_task(scheduler())
    g = dict(DEFAULT_SETTINGS["gateway"]); g.update(SETTINGS.get("gateway") or {})
    if g.get("autostart"):
        try:
            await GATEWAY.start(db.pool_for_gateway, g, db.gateway_feedback)
            JOB.logline(f"Gateway auto-started on {g['bind']}:{g['port']}")
        except Exception as e:  # noqa
            JOB.logline(f"Gateway autostart failed: {e}")


@app.on_event("shutdown")
async def _shutdown():
    await GATEWAY.stop()


def proxy_auth(r):
    return f"{r['username']}:{r['password'] or ''}@" if r.get("username") else ""


# ---------------- API ----------------

@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/api/state")
def api_state():
    safe = dict(SETTINGS)
    k = safe.get("webshare_api_key") or ""
    safe["webshare_api_key_set"] = bool(k)
    safe["webshare_api_key"] = (k[:4] + "…" + k[-4:]) if len(k) > 8 else ("set" if k else "")
    if isinstance(safe.get("gateway"), dict):
        safe["gateway"] = {**safe["gateway"], "auth_pass": "", "auth_pass_set": bool(safe["gateway"].get("auth_pass"))}
    contrib = sorted(db.source_alive_contrib().items(), key=lambda x: -x[1])[:10]
    return {"job": JOB.state, "stats": db.stats(), "settings": safe, "log": list(JOB.log)[-80:],
            "top_sources": [{"name": k, "n": v} for k, v in contrib], "gateway": GATEWAY.snapshot(),
            "export_dir": str(export_dir()) if export_dir() else None,
            "sources_configured": len(all_sources()), "sources_enabled": len(enabled_sources())}


class RunReq(BaseModel):
    kind: str = "full"


@app.post("/api/run")
async def api_run(req: RunReq):
    if req.kind not in ("fetch", "check", "full"):
        raise HTTPException(400, "kind must be fetch|check|full")
    start_job(req.kind)
    LAST_AUTO["t"] = time.time()
    return {"ok": True}


@app.post("/api/stop")
async def api_stop():
    JOB.stop_event.set()
    JOB.set(message="Stopping…")
    return {"ok": True}


@app.get("/api/proxies")
def api_proxies(protocol: str = None, alive: str = "1", anonymity: str = None, country: str = None,
                https: int = 0, search: str = None, sort: str = "latency_ms", order: str = "asc",
                page: int = 1, per_page: int = Query(100, le=1000), max_latency: int = None, reliable: int = 0):
    alive_v = None if alive in ("", "all", None) else (alive == "1")
    total, rows = db.query_proxies(protocol or None, alive_v, anonymity or None, country or None, bool(https),
                                   search or None, sort, order, page, per_page, max_latency, bool(reliable))
    for r in rows:
        r["sources"] = json.loads(r["sources"])
        r["uptime_pct"] = round(100 * r["ok_count"] / r["check_count"], 1) if r.get("check_count") else None
    return {"total": total, "rows": rows, "page": page, "per_page": per_page}


@app.get("/api/sources")
def api_sources():
    stats = {r["id"]: r for r in db.source_rows()}
    contrib = db.source_alive_contrib()
    dis = set(SETTINGS.get("disabled_sources", []))
    auto = SETTINGS.get("auto_disabled") or {}
    out = []
    if "webshare" in stats:
        st = stats["webshare"]
        out.append({"id": "webshare", "name": "Webshare (account)", "url": "https://dashboard.webshare.io/proxy/list", "group": "account",
                    "protocol": "mixed", "parser": "api", "enabled": bool(SETTINGS.get("webshare_api_key")), "last_count": st.get("last_count"),
                    "last_error": st.get("last_error"), "last_ms": st.get("last_ms"), "last_fetch": st.get("last_fetch"),
                    "ok_runs": st.get("ok_runs", 0), "fail_runs": st.get("fail_runs", 0), "alive_contrib": contrib.get("Webshare (account)", 0),
                    "verified": True})
    for m in META_SOURCES:
        sid = "meta_" + m["name"].replace(" ", "_")
        st = stats.get(sid, {})
        out.append({"id": sid, "name": m["name"], "url": m["url"], "group": "meta", "protocol": m["protocol"], "parser": "url list",
                    "enabled": True, "last_count": st.get("last_count"), "last_error": st.get("last_error"), "last_ms": None,
                    "last_fetch": st.get("last_fetch"), "ok_runs": st.get("ok_runs", 0), "fail_runs": st.get("fail_runs", 0),
                    "alive_contrib": 0, "verified": False, "meta": True})
    for s in all_sources():
        st = stats.get(s["id"], {})
        out.append({**s, "enabled": s["id"] not in dis and s["id"] not in auto, "auto_off": auto.get(s["id"], {}).get("reason"),
                    "last_count": st.get("last_count"), "last_error": st.get("last_error"),
                    "last_ms": st.get("last_ms"), "last_fetch": st.get("last_fetch"), "ok_runs": st.get("ok_runs", 0),
                    "fail_runs": st.get("fail_runs", 0), "alive_contrib": contrib.get(s["name"], 0),
                    "verified": s["name"] in VERIFIED_NAMES})
    return out


class ToggleReq(BaseModel):
    id: str
    enabled: bool


@app.post("/api/sources/toggle")
def api_toggle(req: ToggleReq):
    dis = set(SETTINGS.get("disabled_sources", []))
    (dis.discard if req.enabled else dis.add)(req.id)
    SETTINGS["disabled_sources"] = sorted(dis)
    if req.enabled and req.id in (SETTINGS.get("auto_disabled") or {}):
        SETTINGS["auto_disabled"].pop(req.id, None)
        db.clear_source_yield([req.id])
    save_settings(SETTINGS)
    return {"ok": True}


class BulkToggleReq(BaseModel):
    group: str = None
    enabled: bool = True


@app.post("/api/sources/toggle_group")
def api_toggle_group(req: BulkToggleReq):
    dis = set(SETTINGS.get("disabled_sources", []))
    for s in all_sources():
        if req.group in (None, "", "all") or s["group"] == req.group:
            (dis.discard if req.enabled else dis.add)(s["id"])
    SETTINGS["disabled_sources"] = sorted(dis)
    save_settings(SETTINGS)
    return {"ok": True}


@app.post("/api/settings")
def api_settings(body: dict):
    for k, v in body.items():
        if k == "gateway" and isinstance(v, dict):
            g = dict(DEFAULT_SETTINGS["gateway"]); g.update(SETTINGS.get("gateway") or {})
            v = {kk: vv for kk, vv in v.items() if not (kk == "auth_pass" and vv == "")}   # empty password = keep current
            g.update(v); SETTINGS["gateway"] = g
        elif k == "auto_disabled":
            continue
        elif k in DEFAULT_SETTINGS and k != "disabled_sources":
            SETTINGS[k] = type(DEFAULT_SETTINGS[k])(v) if not isinstance(DEFAULT_SETTINGS[k], bool) else bool(v)
    SETTINGS["concurrency"] = max(10, min(2000, SETTINGS["concurrency"]))
    SETTINGS["timeout"] = max(2, min(60, SETTINGS["timeout"]))
    save_settings(SETTINGS)
    return SETTINGS


@app.get("/api/export")
def api_export(format: str = "txt", protocol: str = None, https: int = 0, anonymity: str = None,
               max_latency: int = None, alive: int = 1, scheme: int = 1, reliable: int = 0):
    rows = db.export_rows(protocol or None, bool(alive), bool(https), anonymity or None, max_latency, bool(reliable))
    name = f"proxies_{protocol or 'all'}"
    if format == "json":
        for r in rows:
            r["sources"] = json.loads(r["sources"])
        return Response(json.dumps(rows, indent=1), media_type="application/json",
                        headers={"Content-Disposition": f"attachment; filename={name}.json"})
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["protocol", "ip", "port", "latency_ms", "anonymity", "https_ok", "country_code", "country", "city", "isp", "asn",
                    "hosting", "mobile", "timezone", "exit_ip", "first_seen", "last_seen", "last_checked", "check_count", "ok_count",
                    "uptime_pct", "source_count", "sources"])
        for r in rows:
            up = round(100 * r["ok_count"] / r["check_count"], 1) if r.get("check_count") else ""
            w.writerow([r["protocol"], r["ip"], r["port"], r["latency_ms"], r["anonymity"], r["https_ok"], r["country_code"],
                        r["country"], r["city"], r["isp"], r.get("asn"), r.get("hosting"), r.get("mobile"), r.get("timezone"),
                        r["exit_ip"], r["first_seen"], r["last_seen"], r["last_checked"], r.get("check_count"), r["ok_count"], up,
                        r["source_count"], "|".join(json.loads(r["sources"]))])
        return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={name}.csv"})
    lines = [(f"{r['protocol']}://" if scheme else "") + proxy_auth(r) + f"{r['ip']}:{r['port']}" for r in rows]
    return PlainTextResponse("\n".join(lines), headers={"Content-Disposition": f"attachment; filename={name}.txt"})


class TestReq(BaseModel):
    ip: str
    port: int
    protocol: str = "http"


@app.post("/api/test_one")
async def api_test_one(req: TestReq):
    if req.protocol not in ("http", "socks4", "socks5"):
        raise HTTPException(400, "bad protocol")
    own_ip = JOB.state.get("own_ip") or await get_own_ip()
    judges_full = await get_judges()
    JOB.set(own_ip=own_ip, judges=[j["url"] for j in judges_full])
    if not judges_full:
        raise HTTPException(503, "no judge reachable")
    stored = db.get_proxy(req.ip, req.port, req.protocol) or {}
    r = await check_one(req.ip, req.port, req.protocol, judges_full, own_ip, SETTINGS["timeout"], SETTINGS["https_check"], 0,
                        stored.get("username"), stored.get("password"), retries=2)
    db.save_check_results([r])
    return r


@app.get("/api/random")
def api_random(protocol: str = None, country: str = None, https: int = 0, anonymity: str = None,
               max_latency: int = None, n: int = Query(1, le=100), format: str = "json", reliable: int = 0):
    """Random live proxy - handy for scripts: curl 'http://127.0.0.1:8765/api/random?protocol=socks5&format=txt'"""
    rows = db.random_alive(protocol or None, country or None, bool(https), anonymity or None, max_latency, n, bool(reliable))
    if format == "txt":
        return PlainTextResponse("\n".join(f"{r['protocol']}://{proxy_auth(r)}{r['ip']}:{r['port']}" for r in rows))
    for r in rows:
        r["sources"] = json.loads(r["sources"])
    return rows


@app.get("/api/proxy")
def api_proxy(ip: str, port: int, protocol: str):
    r = db.get_proxy(ip, port, protocol)
    if not r:
        raise HTTPException(404, "not found")
    r["sources"] = json.loads(r["sources"])
    r["uptime_pct"] = round(100 * r["ok_count"] / r["check_count"], 1) if r.get("check_count") else None
    r["history"] = db.history(ip, port, protocol)
    return r


class CustomReq(BaseModel):
    text: str
    protocol: str = "auto"   # http | socks4 | socks5 | auto (use scheme prefix, default http)
    save: bool = True


@app.post("/api/check_custom")
async def api_check_custom(req: CustomReq):
    """Paste any list (ip:port, protocol://ip:port, one per line) and test it right now (max 2000)."""
    entries = []
    seen = set()
    for ip, port, proto, user, pw in parse_text_auth(req.text):
        p = req.protocol if req.protocol in ("http", "socks4", "socks5") else norm_proto(proto, "http")
        key = (ip, port, p)
        if key not in seen:
            seen.add(key); entries.append((ip, port, p, user, pw))
    entries = entries[:2000]
    if not entries:
        raise HTTPException(400, "no ip:port entries found")
    own_ip = JOB.state.get("own_ip") or await get_own_ip()
    judges = await get_judges()
    if not judges:
        raise HTTPException(503, "no judge reachable")
    JOB.set(own_ip=own_ip, judges=[j["url"] for j in judges])
    if req.save:
        db.add_custom(entries)
    results = []
    await check_many(entries, judges, own_ip, concurrency=min(SETTINGS["concurrency"], 150), timeout=SETTINGS["timeout"],
                     https_check=SETTINGS["https_check"], flush=lambda b: results.extend(b), flush_every=50, retries=1)
    if req.save:
        db.save_check_results(results)
    creds = {(e[0], e[1], e[2]): (e[3], e[4]) for e in entries}
    for r in results:
        r["username"], r["password"] = creds.get((r["ip"], r["port"], r["protocol"]), (None, None))
    results.sort(key=lambda r: (not r["alive"], r["latency_ms"] or 1e9))
    return {"total": len(results), "alive": sum(r["alive"] for r in results), "results": results}


class ManyReq(BaseModel):
    items: list


@app.post("/api/test_many")
async def api_test_many(req: ManyReq):
    """Re-test a selection of proxies immediately (max 300)."""
    items = []
    for it in req.items[:300]:
        r = db.get_proxy(it["ip"], int(it["port"]), it["protocol"])
        if r:
            items.append((r["ip"], r["port"], r["protocol"], r.get("username"), r.get("password")))
    if not items:
        raise HTTPException(400, "nothing to test")
    own_ip = JOB.state.get("own_ip") or await get_own_ip()
    judges = await get_judges()
    if not judges:
        raise HTTPException(503, "no judge reachable")
    JOB.set(own_ip=own_ip, judges=[j["url"] for j in judges])
    results = []
    await check_many(items, judges, own_ip, concurrency=min(SETTINGS["concurrency"], 150), timeout=SETTINGS["timeout"],
                     https_check=SETTINGS["https_check"], flush=lambda b: results.extend(b), flush_every=50, retries=2)
    db.save_check_results(results)
    return {"total": len(results), "alive": sum(r["alive"] for r in results), "results": results}


class GatewayReq(BaseModel):
    cfg: dict = {}


@app.post("/api/gateway/start")
async def api_gateway_start(req: GatewayReq):
    g = dict(DEFAULT_SETTINGS["gateway"]); g.update(SETTINGS.get("gateway") or {})
    g.update({kk: vv for kk, vv in (req.cfg or {}).items() if not (kk == "auth_pass" and vv == "")})
    if g.get("bind") == "0.0.0.0" and not (g.get("auth_user") and g.get("auth_pass")):
        JOB.logline("Gateway bound to LAN without a password")
    g["autostart"] = True
    SETTINGS["gateway"] = g; save_settings(SETTINGS)
    try:
        await GATEWAY.start(db.pool_for_gateway, g, db.gateway_feedback)
    except OSError as e:
        raise HTTPException(400, f"cannot listen on port {g['port']}: {e}")
    return GATEWAY.snapshot()


@app.post("/api/gateway/stop")
async def api_gateway_stop():
    await GATEWAY.stop()
    g = dict(DEFAULT_SETTINGS["gateway"]); g.update(SETTINGS.get("gateway") or {})
    g["autostart"] = False
    SETTINGS["gateway"] = g; save_settings(SETTINGS)
    return GATEWAY.snapshot()


@app.get("/api/gateway")
def api_gateway():
    return GATEWAY.snapshot()


class SpeedReq(BaseModel):
    items: list


@app.post("/api/speed")
async def api_speed(req: SpeedReq):
    """Throughput test (~1 MB download) for up to 30 proxies."""
    items = []
    for it in req.items[:30]:
        r = db.get_proxy(it["ip"], int(it["port"]), it["protocol"])
        if r:
            items.append(r)
    if not items:
        raise HTTPException(400, "nothing to test")
    sem = asyncio.Semaphore(6)

    async def one(r):
        async with sem:
            s = await speed_test(r["ip"], r["port"], r["protocol"], r.get("username"), r.get("password"))
            if s["kbps"]:
                db.save_speed(r["ip"], r["port"], r["protocol"], s["kbps"])
            return {"ip": r["ip"], "port": r["port"], "protocol": r["protocol"], **s}
    return await asyncio.gather(*(one(r) for r in items))


class TargetReq(BaseModel):
    url: str
    items: list = []
    n: int = 10
    protocol: str = ""
    https_only: bool = False


@app.post("/api/target_check")
async def api_target_check(req: TargetReq):
    """Fetch a real URL through selected (or N random live) proxies and report status codes."""
    url = req.url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if req.items:
        rows = [r for r in (db.get_proxy(i["ip"], int(i["port"]), i["protocol"]) for i in req.items[:100]) if r]
    else:
        rows = db.random_alive(req.protocol or None, None, req.https_only or url.startswith("https://"), None, None, min(100, max(1, req.n)))
    if not rows:
        raise HTTPException(400, "no proxies to test")
    sem = asyncio.Semaphore(30)

    async def one(r):
        async with sem:
            t = await target_check(r["ip"], r["port"], r["protocol"], url, r.get("username"), r.get("password"))
            return {"ip": r["ip"], "port": r["port"], "protocol": r["protocol"], "country_code": r.get("country_code"), "latency_ms": r.get("latency_ms"), **t}
    res = await asyncio.gather(*(one(r) for r in rows))
    res.sort(key=lambda x: (x["status"] != 200, x["ms"] or 1e9))
    return {"url": url, "total": len(res), "ok": sum(1 for x in res if x["status"] == 200), "results": res}


@app.post("/api/export_now")
def api_export_now():
    n = write_exports()
    return {"files": n, "dir": str(export_dir()) if export_dir() else None}


@app.post("/api/prune")
def api_prune():
    return {"pruned": db.prune_dead(SETTINGS["prune_after_fails"])}


@app.post("/api/clear")
def api_clear():
    if JOB.task and not JOB.task.done():
        raise HTTPException(409, "stop the running job first")
    db.clear_all()
    return {"ok": True}


app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8765")),
                loop="asyncio", reload=False)
