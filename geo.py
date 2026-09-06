"""Geolocate IPs via ip-api.com batch endpoint (free: 100 IPs/request, 15 requests/minute)."""
import asyncio

import aiohttp

BATCH_URL = "http://ip-api.com/batch?fields=query,status,countryCode,country,city,isp,as,hosting,mobile,timezone"


async def geolocate(ips, apply, progress=None, stop_event=None):
    ips = list(ips)
    done = 0
    async with aiohttp.ClientSession() as s:
        for i in range(0, len(ips), 100):
            if stop_event and stop_event.is_set():
                break
            chunk = ips[i:i + 100]
            try:
                async with s.post(BATCH_URL, json=chunk, timeout=aiohttp.ClientTimeout(total=20)) as r:
                    if r.status == 429:
                        await asyncio.sleep(60)
                        continue
                    rows = await r.json()
                rows = [{"ip": x.get("query"), "countryCode": x.get("countryCode"), "country": x.get("country"),
                         "city": x.get("city"), "isp": x.get("isp"), "as": x.get("as"), "timezone": x.get("timezone"),
                         "hosting": int(bool(x.get("hosting"))), "mobile": int(bool(x.get("mobile")))}
                        for x in rows if x.get("status") == "success"]
                if rows:
                    apply(rows)
            except Exception:
                pass
            done += len(chunk)
            if progress:
                progress(done, len(ips))
            if i + 100 < len(ips):
                await asyncio.sleep(4.2)  # stay under 15 req/min
    return done
