"""Async fetching of all sources -> deduplicated proxy candidates."""
import asyncio
import time

import aiohttp

from sources import PARSERS, norm_proto, parse_url_list, discovered_source, source_key

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")


async def fetch_source(session, src, sem, timeout=25):
    """Returns (src, entries, error, elapsed_ms). entries = [(ip, port, proto, cc)]"""
    t0 = time.perf_counter()
    async with sem:
        try:
            async with session.get(src["url"], timeout=aiohttp.ClientTimeout(total=timeout),
                                   headers={"User-Agent": UA, "Accept": "*/*"}, ssl=False) as resp:
                if resp.status != 200:
                    return src, [], f"HTTP {resp.status}", int((time.perf_counter() - t0) * 1000)
                body = await resp.text(errors="replace")
        except asyncio.TimeoutError:
            return src, [], "timeout", int((time.perf_counter() - t0) * 1000)
        except Exception as e:  # noqa
            return src, [], f"{type(e).__name__}: {str(e)[:120]}", int((time.perf_counter() - t0) * 1000)
    try:
        entries = PARSERS[src["parser"]](body, src)
    except Exception as e:  # noqa
        return src, [], f"parse error: {type(e).__name__}: {str(e)[:120]}", int((time.perf_counter() - t0) * 1000)
    # resolve protocol
    resolved = []
    default = src["protocol"] if src["protocol"] != "mixed" else "http"
    for ip, port, proto, cc in entries:
        if src["protocol"] != "mixed":
            p = src["protocol"]
        else:
            p = norm_proto(proto, default) if proto else default
        resolved.append((ip, port, p, cc))
    if not resolved and not src.get("allow_empty"):
        return src, [], "no proxies parsed", int((time.perf_counter() - t0) * 1000)
    return src, resolved, None, int((time.perf_counter() - t0) * 1000)


async def expand_meta(meta_sources, known_sources, timeout=25):
    """Fetch meta files (lists of proxy-list URLs) and return new source dicts not already known.
    Returns (discovered, report) where report = [{name, count, error}]."""
    known = {source_key(s["url"]) for s in known_sources}
    discovered, report, seen = [], [], set()
    connector = aiohttp.TCPConnector(limit=10, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        for m in meta_sources:
            try:
                async with session.get(m["url"], timeout=aiohttp.ClientTimeout(total=timeout),
                                       headers={"User-Agent": UA}, ssl=False) as resp:
                    if resp.status != 200:
                        report.append({"name": m["name"], "count": 0, "error": f"HTTP {resp.status}"})
                        continue
                    body = await resp.text(errors="replace")
            except Exception as e:  # noqa
                report.append({"name": m["name"], "count": 0, "error": f"{type(e).__name__}: {str(e)[:100]}"})
                continue
            urls = parse_url_list(body)
            added = 0
            for u in urls:
                k = source_key(u)
                if k in known or k in seen:
                    continue
                seen.add(k)
                discovered.append(discovered_source(u, m["protocol"], m["name"]))
                added += 1
            report.append({"name": m["name"], "count": len(urls), "new": added, "error": None})
    return discovered, report


async def fetch_all(sources, concurrency=20, timeout=25, progress=None):
    """
    Returns (results, merged)
      results: list of dicts per source {id, name, count, error, ms}
      merged: dict key (ip, port, proto) -> {"sources": set(), "cc": str|None}
    """
    sem = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    results, merged = [], {}
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [asyncio.create_task(fetch_source(session, s, sem, timeout)) for s in sources]
        done = 0
        for fut in asyncio.as_completed(tasks):
            src, entries, err, ms = await fut
            done += 1
            uniq = set()
            for ip, port, proto, cc in entries:
                key = (ip, port, proto)
                uniq.add(key)
                rec = merged.setdefault(key, {"sources": set(), "cc": None})
                rec["sources"].add(src["name"])
                if cc and not rec["cc"]:
                    rec["cc"] = cc
            results.append({"id": src["id"], "name": src["name"], "url": src["url"], "group": src["group"],
                            "protocol": src["protocol"], "count": len(uniq), "error": err, "ms": ms})
            if progress:
                progress(done, len(sources), src["name"], len(uniq), err)
    return results, merged
