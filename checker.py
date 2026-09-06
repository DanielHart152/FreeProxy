"""Concurrent proxy liveness / anonymity / HTTPS checks via aiohttp + aiohttp_socks."""
import asyncio
import json
import re
import time

import aiohttp
from aiohttp_socks import ProxyConnector, ProxyType

JUDGES = [
    {"url": "http://azenv.net/", "kind": "azenv"},
    {"url": "http://mojeip.net.pl/asdfa/azenv.php", "kind": "azenv"},
    {"url": "http://www.proxy-listen.de/azenv.php", "kind": "azenv"},
    {"url": "http://httpheader.net/azenv.php", "kind": "azenv"},
    {"url": "http://proxyjudge.us/azenv.php", "kind": "azenv"},
]
HTTPS_TARGET = "https://api.ipify.org?format=json"
# Tiny pages with fixed, known content. A real proxy returns them verbatim; an "echo" honeypot, a captive
# portal or an ad-injecting proxy does not. Checked once per live proxy.
VERIFY_URLS = [("http://www.msftconnecttest.com/connecttest.txt", "Microsoft Connect Test"),
               ("http://detectportal.firefox.com/success.txt", "success")]
OWN_IP_URLS = ["https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"]

PROXY_HEADERS = ("HTTP_VIA", "HTTP_X_FORWARDED_FOR", "HTTP_FORWARDED", "HTTP_X_PROXY_ID", "HTTP_PROXY_CONNECTION",
                 "HTTP_X_REAL_IP", "HTTP_X_FORWARDED", "HTTP_CLIENT_IP", "HTTP_X_CLUSTER_CLIENT_IP")
PROXY_HEADERS_HTTPBIN = ("Via", "X-Forwarded-For", "Forwarded", "X-Proxy-Id", "Proxy-Connection", "X-Real-Ip", "Client-Ip")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
PTYPE = {"http": ProxyType.HTTP, "socks4": ProxyType.SOCKS4, "socks5": ProxyType.SOCKS5}


async def get_own_ip():
    async with aiohttp.ClientSession() as s:
        for u in OWN_IP_URLS:
            try:
                async with s.get(u, timeout=aiohttp.ClientTimeout(total=8)) as r:
                    t = (await r.text()).strip()
                    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", t):
                        return t
            except Exception:
                continue
    return None


async def probe_judges():
    """Return judges that answer directly and contain the expected marker (probed in parallel)."""
    async def one(s, j):
        try:
            t0 = time.perf_counter()
            async with s.get(j["url"], timeout=aiohttp.ClientTimeout(total=8), headers={"User-Agent": UA}) as r:
                body = await r.text()
            if (j["kind"] == "azenv" and "REMOTE_ADDR" in body) or (j["kind"] == "httpbin" and '"origin"' in body):
                return {**j, "ms": int((time.perf_counter() - t0) * 1000)}
        except Exception:
            return None
    async with aiohttp.ClientSession() as s:
        res = await asyncio.gather(*(one(s, j) for j in JUDGES))
    good = [r for r in res if r]
    good.sort(key=lambda x: x["ms"])
    return good


def judge_result(kind, body, own_ip):
    """-> (exit_ip, anonymity) or (None, None) if body isn't a valid judge page."""
    if kind == "azenv":
        m = re.search(r"REMOTE_ADDR\s*=\s*(\d{1,3}(?:\.\d{1,3}){3})", body)
        if not m:
            return None, None
        exit_ip = m.group(1)
        if own_ip and own_ip in body:
            return exit_ip, "transparent"
        if any(h in body for h in PROXY_HEADERS):
            return exit_ip, "anonymous"
        return exit_ip, "elite"
    try:
        doc = json.loads(body)
        origin = doc.get("origin", "")
        headers = doc.get("headers", {})
    except Exception:
        return None, None
    if not origin:
        return None, None
    exit_ip = origin.split(",")[0].strip()
    if own_ip and own_ip in body:
        return exit_ip, "transparent"
    if any(h in headers for h in PROXY_HEADERS_HTTPBIN):
        return exit_ip, "anonymous"
    return exit_ip, "elite"


async def check_one(ip, port, protocol, judges, own_ip, timeout, https_check, judge_idx, username=None, password=None, retries=1):
    """Test a proxy. On failure, retry through a different judge up to `retries` times, so a judge that a
    particular proxy cannot reach does not get reported as a dead proxy."""
    res = None
    for attempt in range(retries + 1):
        res = await _check_once(ip, port, protocol, judges, own_ip, timeout, https_check, judge_idx + attempt, username, password)
        if res["alive"] or len(judges) < 2:
            break
        res["error"] = (res["error"] or "failed") + (f" (after {attempt + 1} judges)" if attempt else "")
    return res


async def _check_once(ip, port, protocol, judges, own_ip, timeout, https_check, judge_idx, username=None, password=None):
    judge = judges[judge_idx % len(judges)]
    res = {"ip": ip, "port": port, "protocol": protocol, "alive": False, "latency_ms": None,
           "exit_ip": None, "anonymity": None, "https_ok": None, "error": None, "judge": judge["url"], "verified": None}
    t0 = time.perf_counter()
    try:
        # NOTE: ssl left at default so the HTTPS test verifies the target certificate - a proxy that
        # man-in-the-middles TLS cannot pass it.
        connector = ProxyConnector(proxy_type=PTYPE[protocol], host=ip, port=port, rdns=True,
                                   username=username or None, password=password or None)
        async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=timeout)) as s:
            async with s.get(judge["url"], headers={"User-Agent": UA}, allow_redirects=False) as r:
                if r.status != 200:
                    res["error"] = f"judge HTTP {r.status}"
                    return res
                body = await r.text(errors="replace")
            exit_ip, anon = judge_result(judge["kind"], body, own_ip)
            if not exit_ip:
                res["error"] = "invalid judge response"
                return res
            res.update(alive=True, latency_ms=int((time.perf_counter() - t0) * 1000), exit_ip=exit_ip, anonymity=anon)
            # content verification: does the proxy really fetch what we ask for?
            verdict = None
            for vurl, expect in VERIFY_URLS:
                try:
                    async with s.get(vurl, headers={"User-Agent": UA}, allow_redirects=False,
                                     timeout=aiohttp.ClientTimeout(total=timeout)) as rv:
                        vb = (await rv.text(errors="replace")).strip()
                    if rv.status == 200 and vb == expect:
                        verdict = True
                        break
                    if rv.status == 200:
                        verdict = False      # got a 200 with the wrong body: echo / hijack / injected page
                        break
                except Exception:
                    continue                 # unreachable -> try the next verify URL
            if verdict is False:
                res.update(alive=False, latency_ms=None, exit_ip=None, anonymity=None,
                           error="fake proxy: returns its own page for every URL", verified=0)
                return res
            res["verified"] = 1 if verdict else 0
            if https_check:
                try:
                    async with s.get(HTTPS_TARGET, headers={"User-Agent": UA},
                                     timeout=aiohttp.ClientTimeout(total=timeout)) as r2:
                        t = await r2.text(errors="replace")
                        res["https_ok"] = int(r2.status == 200 and '"ip"' in t)
                except Exception:
                    res["https_ok"] = 0
    except asyncio.TimeoutError:
        res["error"] = "timeout"
    except Exception as e:  # noqa
        msg = str(e) or type(e).__name__
        res["error"] = msg.encode("utf-8", "replace").decode("utf-8", "replace")[:120]
    for k in ("exit_ip", "anonymity"):
        if isinstance(res[k], str):
            res[k] = res[k].encode("utf-8", "replace").decode("utf-8", "replace")
    return res


SPEED_URLS = ["http://cachefly.cachefly.net/1mb.test", "https://cachefly.cachefly.net/1mb.test",
              "https://speed.cloudflare.com/__down?bytes=1000000", "https://proof.ovh.net/files/1Mb.dat"]


async def speed_test(ip, port, protocol, username=None, password=None, timeout=20, max_bytes=1_000_000):
    """Download ~1 MB through the proxy; returns dict(kbps, bytes, ms, error)."""
    res = {"kbps": None, "bytes": 0, "ms": None, "error": None}
    for url in SPEED_URLS:
        try:
            connector = ProxyConnector(proxy_type=PTYPE[protocol], host=ip, port=port, rdns=True, ssl=False,
                                       username=username or None, password=password or None)
            t0 = time.perf_counter()
            got = 0
            async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=timeout)) as s:
                async with s.get(url, headers={"User-Agent": UA}) as r:
                    if r.status not in (200, 206):
                        res["error"] = f"HTTP {r.status}"
                        continue
                    async for chunk in r.content.iter_chunked(65536):
                        got += len(chunk)
                        if got >= max_bytes:
                            break
            dt = time.perf_counter() - t0
            if got < 50_000:
                res["error"] = "too little data"
                continue
            res.update(kbps=int(got * 8 / 1000 / dt), bytes=got, ms=int(dt * 1000), error=None)
            return res
        except asyncio.TimeoutError:
            res["error"] = "timeout"
        except Exception as e:  # noqa
            res["error"] = (str(e) or type(e).__name__)[:100]
    return res


async def target_check(ip, port, protocol, url, username=None, password=None, timeout=12):
    """GET `url` through the proxy; returns dict(status, ms, bytes, error, title)."""
    res = {"status": None, "ms": None, "bytes": 0, "error": None, "title": None}
    try:
        connector = ProxyConnector(proxy_type=PTYPE[protocol], host=ip, port=port, rdns=True, ssl=False,
                                   username=username or None, password=password or None)
        t0 = time.perf_counter()
        async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=timeout)) as s:
            async with s.get(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"}, allow_redirects=True) as r:
                body = await r.content.read(300_000)
                res.update(status=r.status, ms=int((time.perf_counter() - t0) * 1000), bytes=len(body))
                m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                if m:
                    res["title"] = m.group(1).decode(errors="replace").strip()[:80]
    except asyncio.TimeoutError:
        res["error"] = "timeout"
    except Exception as e:  # noqa
        res["error"] = (str(e) or type(e).__name__)[:100]
    return res


async def check_many(candidates, judges, own_ip, concurrency=400, timeout=8, https_check=True,
                     progress=None, stop_event=None, flush=None, flush_every=500, retries=None):
    """
    candidates: iterable of (ip, port, protocol) or (ip, port, protocol, username, password).
    progress(done, total, alive) called periodically; flush(list_of_results) called every flush_every results.
    Returns (checked, alive).
    """
    queue = asyncio.Queue()
    for i, c in enumerate(candidates):
        queue.put_nowait((i, c))
    total = queue.qsize()
    done = alive = 0
    buffer = []
    lock = asyncio.Lock()

    async def worker():
        nonlocal done, alive
        while True:
            if stop_event and stop_event.is_set():
                return
            try:
                i, cand = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            ip, port, proto = cand[:3]
            user, pw = (cand[3], cand[4]) if len(cand) >= 5 else (None, None)
            was_alive = bool(cand[5]) if len(cand) >= 6 else True
            rt = retries if retries is not None else (1 if was_alive else 0)
            r = await check_one(ip, port, proto, judges, own_ip, timeout, https_check, i, user, pw, retries=rt)
            async with lock:
                done += 1
                alive += int(r["alive"])
                buffer.append(r)
                if len(buffer) >= flush_every:
                    batch, buffer[:] = list(buffer), []
                    if flush:
                        try:
                            flush(batch)
                        except Exception as e:  # noqa
                            print("flush error:", type(e).__name__, str(e)[:200])
                if progress and (done % 50 == 0 or done == total):
                    progress(done, total, alive)

    workers = [asyncio.create_task(worker()) for _ in range(min(concurrency, max(total, 1)))]
    await asyncio.gather(*workers)
    if buffer and flush:
        flush(list(buffer))
    if progress:
        progress(done, total, alive)
    return done, alive
