"""
Registry of free proxy data sources + parsers.

Each source: name, url, protocol ("http" | "socks4" | "socks5" | "mixed"), parser, group.
"mixed" means the parser must discover the protocol (scheme prefix, JSON field, table column);
entries without a discoverable protocol default to http.
"""
import base64
import json
import re
from datetime import datetime, timedelta, timezone

IP_PORT_RE = re.compile(
    r"(?:\b(https?|socks4|socks5|socks)://)?"
    r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r"[:\s|]+(\d{2,5})\b",
    re.I,
)
IP_RE = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b")

PROTOCOLS = ("http", "socks4", "socks5")


def norm_proto(p, default="http"):
    if not p:
        return default
    p = p.lower()
    if p in ("http", "https"):
        return "http"
    if p in ("socks4", "socks4a"):
        return "socks4"
    if p in ("socks5", "socks5h", "socks"):
        return "socks5"
    return default


def _valid_port(port):
    try:
        port = int(port)
    except ValueError:
        return None
    return port if 1 <= port <= 65535 else None


def _is_public_ip(ip):
    a, b = (int(x) for x in ip.split(".")[:2])
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    return True


# ---------- parsers: each returns list of (ip, port, protocol|None, country_code|None) ----------

def parse_text(body, src):
    out = []
    for m in IP_PORT_RE.finditer(body):
        scheme, ip, port = m.group(1), m.group(2), _valid_port(m.group(3))
        if not port or not _is_public_ip(ip):
            continue
        out.append((ip, port, norm_proto(scheme, None) if scheme else None, None))
    return out


def parse_loose_html(body, src):
    """IP in one cell, port in the next: find IP then the first standalone number within 400 chars."""
    text = re.sub(r"<[^>]+>", " ", body)
    out = []
    for m in IP_RE.finditer(text):
        ip = m.group(1)
        if not _is_public_ip(ip):
            continue
        window = text[m.end(): m.end() + 400]
        pm = re.search(r"[:\s]+(\d{2,5})\b", window)
        if not pm:
            continue
        # skip if the number found is part of another IP address
        if re.match(r"[:\s]+\d{1,3}\.\d", window):
            continue
        port = _valid_port(pm.group(1))
        if port:
            out.append((ip, port, None, None))
    return out


def parse_fpl_table(body, src):
    """free-proxy-list.net family. Rows: <tr><td>ip</td><td>port</td><td>CC</td><td>Country</td><td>...</td>"""
    out = []
    row_re = re.compile(
        r"<tr>\s*<td>((?:\d{1,3}\.){3}\d{1,3})</td>\s*<td>(\d+)</td>\s*<td>([A-Z]{2})?</td>\s*<td[^>]*>[^<]*</td>\s*<td>([^<]*)</td>",
        re.I,
    )
    for m in row_re.finditer(body):
        ip, port, cc, fifth = m.group(1), _valid_port(m.group(2)), m.group(3), m.group(4).strip().lower()
        if not port or not _is_public_ip(ip):
            continue
        proto = None
        if "socks" in src["url"]:
            proto = "socks5" if "5" in fifth else ("socks4" if "4" in fifth else None)
        out.append((ip, port, proto, cc))
    if not out:  # fallback: textarea list
        out = parse_text(body, src)
    return out


def parse_geonode_json(body, src):
    data = json.loads(body).get("data", [])
    out = []
    for row in data:
        ip, port = row.get("ip"), _valid_port(str(row.get("port", "")))
        if not ip or not port or not _is_public_ip(ip):
            continue
        protos = [norm_proto(p) for p in (row.get("protocols") or [])] or [None]
        cc = row.get("country")
        for p in set(protos):
            out.append((ip, port, p, cc))
    return out


def parse_json_generic(body, src):
    """Any JSON: list of objects, or object with a list under data/proxies/result."""
    doc = json.loads(body)
    if isinstance(doc, dict):
        for k in ("data", "proxies", "result", "results", "list"):
            if isinstance(doc.get(k), list):
                doc = doc[k]
                break
    out = []
    if not isinstance(doc, list):
        return out
    for row in doc:
        if isinstance(row, str):
            out.extend(parse_text(row, src))
            continue
        if not isinstance(row, dict):
            continue
        ip = row.get("ip") or row.get("host") or row.get("addr") or row.get("address")
        port = row.get("port")
        if ip and ":" in str(ip) and not port:
            ip, port = str(ip).split(":", 1)
        proto = row.get("protocol") or row.get("type") or row.get("proto")
        if isinstance(proto, list):
            proto = proto[0] if proto else None
        cc = row.get("country") or row.get("country_code") or row.get("countryCode")
        port = _valid_port(str(port or ""))
        if not ip or not port or not IP_RE.fullmatch(str(ip)) or not _is_public_ip(ip):
            continue
        out.append((ip, port, norm_proto(proto, None) if proto else None, cc if cc and len(str(cc)) == 2 else None))
    return out


def parse_advanced_name(body, src):
    out = []
    row_re = re.compile(r'data-ip="([A-Za-z0-9+/=]+)"[^>]*>.*?data-port="([A-Za-z0-9+/=]+)"', re.S)
    for m in row_re.finditer(body):
        try:
            ip = base64.b64decode(m.group(1)).decode()
            port = _valid_port(base64.b64decode(m.group(2)).decode())
        except Exception:
            continue
        if port and IP_RE.fullmatch(ip) and _is_public_ip(ip):
            out.append((ip, port, None, None))
    return out


def parse_proxy_list_org(body, src):
    out = []
    for m in re.finditer(r"Proxy\('([A-Za-z0-9+/=]+)'\)", body):
        try:
            dec = base64.b64decode(m.group(1)).decode()
        except Exception:
            continue
        out.extend(parse_text(dec, src))
    return out


def parse_freeproxy_cz(body, src):
    out = []
    row_re = re.compile(r'Base64\.decode\("([A-Za-z0-9+/=]+)"\).*?<span class="fport"[^>]*>(\d+)</span>', re.S)
    for m in row_re.finditer(body):
        try:
            ip = base64.b64decode(m.group(1)).decode()
        except Exception:
            continue
        port = _valid_port(m.group(2))
        if port and IP_RE.fullmatch(ip) and _is_public_ip(ip):
            out.append((ip, port, None, None))
    return out


def parse_checkerproxy(body, src):
    out = []
    for row in json.loads(body):
        addr = row.get("addr", "")
        t = row.get("type")  # 1=http, 2=https, 4=socks5
        proto = {1: "http", 2: "http", 4: "socks5"}.get(t)
        for ip, port, _, _ in parse_text(addr, src):
            out.append((ip, port, proto, None))
    return out


AUTH_RE = re.compile(
    r"(?:\b(https?|socks4|socks5|socks)://)?"
    r"(?:([^\s:@/]+):([^\s@/]+)@)?"
    r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r":(\d{2,5})\b"
    r"(?::([^\s:@/]+):([^\s:@/]+))?",
    re.I,
)


def parse_text_auth(body):
    """For user-supplied lists. Accepts scheme://user:pass@ip:port and ip:port:user:pass.
    Returns [(ip, port, proto|None, username|None, password|None)]."""
    out = []
    for m in AUTH_RE.finditer(body):
        scheme, u1, p1, ip, port, u2, p2 = m.groups()
        port = _valid_port(port)
        if not port or not _is_public_ip(ip):
            continue
        user, pw = (u1, p1) if u1 else (u2, p2)
        out.append((ip, port, norm_proto(scheme, None) if scheme else None, user, pw))
    return out


PARSERS = {
    "text": parse_text,
    "loose_html": parse_loose_html,
    "fpl_table": parse_fpl_table,
    "geonode_json": parse_geonode_json,
    "json": parse_json_generic,
    "advanced_name": parse_advanced_name,
    "proxy_list_org": parse_proxy_list_org,
    "freeproxy_cz": parse_freeproxy_cz,
    "checkerproxy": parse_checkerproxy,
}


def _gh(user_repo, branch, path):
    return f"https://raw.githubusercontent.com/{user_repo}/{branch}/{path}"


def _yesterday():
    return (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")


def _S(name, url, protocol="mixed", parser="text", group="github", **kw):
    d = {"name": name, "url": url, "protocol": protocol, "parser": parser, "group": group}
    d.update(kw)
    return d


def build_sources():
    S = []
    # ---------------- public APIs ----------------
    S.append(_S("ProxyScrape API (all)",
                "https://api.proxyscrape.com/v4/free-proxy-list/get?request=displayproxies&protocol=all&proxy_format=protocolipport&format=text&timeout=10000",
                "mixed", "text", "api"))
    for p in PROTOCOLS:
        S.append(_S(f"ProxyScrape v2 {p}",
                    f"https://api.proxyscrape.com/v2/?request=displayproxies&protocol={p}&timeout=10000&country=all",
                    p, "text", "api"))
    for page in range(1, 6):
        S.append(_S(f"Geonode API p{page}",
                    f"https://proxylist.geonode.com/api/proxy-list?limit=500&page={page}&sort_by=lastChecked&sort_desc=true",
                    "mixed", "geonode_json", "api", allow_empty=page > 2))
    for p in ("http", "https", "socks4", "socks5"):
        S.append(_S(f"Proxy-List.download {p}", f"https://www.proxy-list.download/api/v1/get?type={p}",
                    norm_proto(p), "text", "api"))
    S.append(_S("Proxifly (all)", "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt",
                "mixed", "text", "api"))
    S.append(_S("DataBay API", "https://databay.com/api/v1/proxy-list?format=json", "mixed", "json", "api"))
    S.append(_S("spys.me HTTP", "https://spys.me/proxy.txt", "http", "text", "api"))
    S.append(_S("spys.me SOCKS", "https://spys.me/socks.txt", "socks5", "text", "api"))
    for p in PROTOCOLS:
        S.append(_S(f"OpenProxyList API {p}", f"https://api.openproxylist.xyz/{p}.txt", p, "text", "api"))
    for p in ("http", "https", "socks4", "socks5"):
        S.append(_S(f"ProxySpace {p}", f"https://proxyspace.pro/{p}.txt", norm_proto(p), "text", "api"))
    S.append(_S("PubProxy API", "http://pubproxy.com/api/proxy?limit=5&format=txt&type=http", "http", "text", "api"))

    # ---------------- HTML list sites ----------------
    S.append(_S("free-proxy-list.net", "https://free-proxy-list.net/", "http", "fpl_table", "web"))
    S.append(_S("sslproxies.org", "https://www.sslproxies.org/", "http", "fpl_table", "web"))
    S.append(_S("us-proxy.org", "https://www.us-proxy.org/", "http", "fpl_table", "web"))
    S.append(_S("socks-proxy.net", "https://www.socks-proxy.net/", "mixed", "fpl_table", "web"))
    S.append(_S("free-proxy-list.net anonymous", "https://free-proxy-list.net/anonymous-proxy.html", "http", "fpl_table", "web"))
    S.append(_S("free-proxy-list.net uk", "https://free-proxy-list.net/uk-proxy.html", "http", "fpl_table", "web"))
    for p in ("http", "https", "socks4", "socks5"):
        S.append(_S(f"advanced.name {p}", f"https://advanced.name/freeproxy?type={p}", norm_proto(p), "advanced_name", "web"))
    S.append(_S("proxy-list.org", "https://proxy-list.org/english/index.php?p=1", "http", "proxy_list_org", "web"))
    S.append(_S("free-proxy.cz", "http://free-proxy.cz/en/", "http", "freeproxy_cz", "web"))
    for p in ("http", "socks4", "socks5"):
        S.append(_S(f"freeproxy.world {p}", f"https://www.freeproxy.world/?type={p}&page=1", p, "loose_html", "web"))
    S.append(_S("proxynova.com", "https://www.proxynova.com/proxy-server-list/", "http", "loose_html", "web"))
    S.append(_S("proxydb.net", "https://proxydb.net/?protocol=http&protocol=https&protocol=socks4&protocol=socks5", "http", "loose_html", "web"))
    S.append(_S("my-proxy.com", "https://www.my-proxy.com/free-proxy-list.html", "http", "text", "web"))
    S.append(_S("my-proxy.com socks", "https://www.my-proxy.com/free-socks-5-proxy.html", "socks5", "text", "web"))
    S.append(_S("proxyshare.com", "https://www.proxyshare.com/free-proxy/", "http", "loose_html", "web"))
    S.append(_S("freevpnnode.com", "https://www.freevpnnode.com/free-proxy/", "http", "loose_html", "web"))
    S.append(_S("marsproxies.com free", "https://marsproxies.com/free-proxy-list/", "http", "loose_html", "web"))
    S.append(_S("openproxy.space http", "https://openproxy.space/list/http", "http", "text", "web"))
    S.append(_S("freeproxyupdate.com", "https://freeproxyupdate.com/", "http", "loose_html", "web"))

    # ---------------- GitHub raw lists ----------------
    G = []
    G += [("iplocate", _gh("iplocate/free-proxy-list", "main", f"protocols/{p}.txt"), p) for p in PROTOCOLS]
    G += [("monosans", _gh("monosans/proxy-list", "main", f"proxies/{p}.txt"), p) for p in PROTOCOLS]
    G += [("jetkai", _gh("jetkai/proxy-list", "main", f"online-proxies/txt/proxies-{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("ShiftyTR", _gh("ShiftyTR/Proxy-List", "master", f"{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("roosterkid", _gh("roosterkid/openproxylist", "main", f"{p.upper()}_RAW.txt"), p) for p in ("https", "socks4", "socks5")]
    G += [("TheSpeedX", _gh("TheSpeedX/PROXY-List", "master", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("clarketm", _gh("clarketm/proxy-list", "master", "proxy-list-raw.txt"), "http")]
    G += [("hookzof", _gh("hookzof/socks5_list", "master", "proxy.txt"), "socks5")]
    G += [("proxyscrape mirror", _gh("proxyscrape/free-proxy-list", "main", "proxies/all/data.txt"), "mixed")]
    G += [("proxifly mirror", _gh("proxifly/free-proxy-list", "main", "proxies/all/data.txt"), "mixed")]
    G += [("dinoz0rg", _gh("dinoz0rg/proxy-list", "main", f"checked_proxies/{p}.txt"), p) for p in PROTOCOLS]
    G += [("vmheaven", _gh("vmheaven/VMHeaven-Free-Proxy-Updated", "main", f"{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("sunny9577", _gh("sunny9577/proxy-scraper", "master", f"generated/{p}_proxies.txt"), p) for p in PROTOCOLS]
    G += [("zloi-user hideip.me", _gh("zloi-user/hideip.me", "master", f"{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("vakhov", _gh("vakhov/fresh-proxy-list", "master", f"{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("Anonym0usWork1221", _gh("Anonym0usWork1221/Free-Proxies", "main", f"proxy_files/{p}_proxies.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("elliottophellia", _gh("elliottophellia/proxylist", "master", f"results/{p}/global/{p}_checked.txt"), p) for p in PROTOCOLS]
    G += [("databay-labs", _gh("databay-labs/free-proxy-list", "master", f"{p}.txt"), p) for p in ("http", "socks5")]
    G += [("gitrecon1455", _gh("gitrecon1455/fresh-proxy-list", "main", "proxylist.txt"), "mixed")]
    G += [("Vann-Dev", _gh("Vann-Dev/proxy-list", "main", f"proxies/{p}.txt"), p) for p in ("http", "https")]
    G += [("Zaeem20", _gh("Zaeem20/FREE_PROXIES_LIST", "master", f"{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("KangProxy", _gh("officialputuid/KangProxy", "main", f"{p}/{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("ErcinDedeoglu", _gh("ErcinDedeoglu/proxies", "main", f"proxies/{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("MuRongPIG", _gh("MuRongPIG/Proxy-Master", "main", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("prxchk", _gh("prxchk/proxy-list", "main", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("ALIILAPRO", _gh("ALIILAPRO/Proxy", "main", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("rdavydov", _gh("rdavydov/proxy-list", "main", f"proxies/{p}.txt"), p) for p in PROTOCOLS]
    G += [("casals-ar", _gh("casals-ar/proxy-list", "main", p), p) for p in PROTOCOLS]
    G += [("zevtyardt", _gh("zevtyardt/proxy-list", "main", "all.txt"), "mixed")]
    G += [("andigwandi", _gh("andigwandi/free-proxy", "main", "proxy_list.txt"), "http")]
    G += [("TuanMinPay", _gh("TuanMinPay/live-proxy", "master", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("saisuiu Lionkings", _gh("saisuiu/Lionkings-Http-Proxys-Proxies", "main", "free.txt"), "http")]
    G += [("opsxcq", _gh("opsxcq/proxy-list", "master", "list.txt"), "http")]
    G += [("im-razvan", _gh("im-razvan/proxy_list", "main", f"{p}.txt"), p) for p in ("http", "socks5")]
    G += [("MrMarble", _gh("MrMarble/proxy-list", "main", "all.txt"), "mixed")]
    G += [("yuceltoluyag GoodProxy", _gh("yuceltoluyag/GoodProxy", "main", "raw.txt"), "http")]
    G += [("ObcbO getproxy", _gh("ObcbO/getproxy", "master", f"file/{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("Firdoxx", _gh("Firdoxx/proxy-list", "main", p), p) for p in PROTOCOLS]
    G += [("r00tee", _gh("r00tee/Proxy-List", "main", f"{p.capitalize()}.txt"), p) for p in ("https", "socks4", "socks5")]
    G += [("proxy4parsing", _gh("proxy4parsing/proxy-list", "main", "http.txt"), "http")]
    G += [("Tsprnay", _gh("Tsprnay/Proxy-lists", "master", f"proxies/{p}.txt"), p) for p in PROTOCOLS + ("https",)]
    G += [("berkay-digital", _gh("berkay-digital/Proxy-Scraper", "main", "proxies.txt"), "http")]
    G += [("hendrikbgr", _gh("hendrikbgr/Free-Proxy-Repo", "master", "proxy_list.txt"), "http")]
    G += [("almroot", _gh("almroot/proxylist", "master", "list.txt"), "http")]
    G += [("aslisk", _gh("aslisk/proxyhttps", "main", "https.txt"), "http")]
    G += [("B4RC0DE-TM", _gh("B4RC0DE-TM/proxy-list", "main", f"{p.upper()}.txt"), p) for p in PROTOCOLS]
    G += [("ProxyScraper/ProxyScraper", _gh("ProxyScraper/ProxyScraper", "main", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("themiralay", _gh("themiralay/Proxy-List-World", "master", "data.txt"), "http")]
    G += [("dpangestuw", _gh("dpangestuw/Free-Proxy", "main", f"{p}_proxies.txt"), p) for p in PROTOCOLS]
    G += [("zebbern", _gh("zebbern/Proxy-Scraper", "main", f"{p}.txt"), p) for p in PROTOCOLS]
    G += [("Skillter ProxyGather", _gh("Skillter/ProxyGather", "master", f"proxies/working-proxies-{p}.txt"), p) for p in PROTOCOLS]
    G += [("SevenworksDev", _gh("SevenworksDev/proxy-list", "main", f"proxies/{p}.txt"), p) for p in PROTOCOLS]
    for name, url, proto in G:
        label = name if proto == "mixed" else f"{name} {proto}"
        S.append(_S(label, url, norm_proto(proto) if proto != "mixed" else "mixed", "text", "github"))

    # assign stable ids
    for i, s in enumerate(S):
        s["id"] = f"s{i:03d}"
    return S


SOURCES = build_sources()

# ---------------- meta sources: files that list OTHER proxy-list URLs ----------------
META_SOURCES = [
    {"name": "gfpcom sources http", "url": _gh("gfpcom/free-proxy-list", "main", "sources/http.txt"), "protocol": "http"},
    {"name": "gfpcom sources socks4", "url": _gh("gfpcom/free-proxy-list", "main", "sources/socks4.txt"), "protocol": "socks4"},
    {"name": "gfpcom sources socks5", "url": _gh("gfpcom/free-proxy-list", "main", "sources/socks5.txt"), "protocol": "socks5"},
]

_GH_RAW_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+)/raw/(?:refs/heads/)?([^/]+)/(.+)$")
_RAW_REFS_RE = re.compile(r"^https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/refs/heads/([^/]+)/(.+)$")


def normalize_url(u):
    """Canonical form so the same file reached by different GitHub URL styles is one source."""
    u = u.strip().split(",")[0].strip()          # gfpcom appends ',,SpaceURL' style format hints
    m = _GH_RAW_RE.match(u)
    if m:
        u = f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}/{m.group(4)}"
    m = _RAW_REFS_RE.match(u)
    if m:
        u = f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}/{m.group(4)}"
    return u.rstrip("/")


def source_key(u):
    return normalize_url(u).split("?")[0].lower()


def parse_url_list(body):
    out = []
    for line in body.splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")):
            out.append(normalize_url(line))
    return list(dict.fromkeys(out))


def discovered_source(url, protocol, via):
    """Build a source dict for a URL found inside a meta source."""
    import hashlib
    key = source_key(url)
    sid = "m" + hashlib.sha1(key.encode()).hexdigest()[:10]
    parts = key.split("/")
    if "raw.githubusercontent.com" in key and len(parts) >= 7:
        name = f"{parts[3]}/{parts[4]} {'/'.join(parts[6:])}"
    else:
        name = key.replace("https://", "").replace("http://", "")
    if len(name) > 60:
        name = name[:57] + "…"
    return {"id": sid, "name": name, "url": url, "protocol": protocol, "parser": "text", "group": "discovered", "via": via}
