"""Account-based providers that hand out authenticated proxies (free plans included).

Webshare: free plan = 10 datacenter proxies, 1 GB/month, HTTP + SOCKS5, no card.
API key: https://dashboard.webshare.io/userapi/keys  ->  Settings tab -> "Webshare API key".
"""
import aiohttp

WEBSHARE_URL = "https://proxy.webshare.io/api/v2/proxy/list/?mode=direct&page={page}&page_size=100"


async def fetch_webshare(api_key, timeout=25):
    """-> (entries, error). entries = [(ip, port, protocol, username, password, country_code)]"""
    entries, page = [], 1
    headers = {"Authorization": f"Token {api_key.strip()}"}
    try:
        async with aiohttp.ClientSession(headers=headers) as s:
            while page <= 20:
                async with s.get(WEBSHARE_URL.format(page=page), timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                    if r.status == 401:
                        return [], "invalid API key (401)"
                    if r.status != 200:
                        return [], f"HTTP {r.status}"
                    doc = await r.json()
                for row in doc.get("results", []):
                    if not row.get("valid", True):
                        continue
                    ip, port = row.get("proxy_address"), int(row.get("port", 0))
                    user, pw, cc = row.get("username"), row.get("password"), row.get("country_code")
                    if ip and port:
                        # Webshare proxies speak both HTTP and SOCKS5 on the same port
                        entries.append((ip, port, "http", user, pw, cc))
                        entries.append((ip, port, "socks5", user, pw, cc))
                if not doc.get("next"):
                    break
                page += 1
    except Exception as e:  # noqa
        return [], f"{type(e).__name__}: {str(e)[:100]}"
    return entries, None
