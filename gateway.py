"""Local rotating proxy gateway.

Listens on 127.0.0.1:<port> as a plain HTTP proxy (supports absolute-URI requests and CONNECT).
Every incoming connection is forwarded through one of the live proxies in the database
(HTTP, SOCKS4 or SOCKS5 upstream), picked at random or sticky for N seconds. Failed upstreams are
retried with another proxy and temporarily penalised.

Point any app at http://127.0.0.1:<port> and it gets rotation for free:
    curl -x http://127.0.0.1:8899 https://api.ipify.org
"""
import asyncio
import base64
import collections
import random
import time
from urllib.parse import urlsplit

from python_socks import ProxyType
from python_socks.async_.asyncio import Proxy

PTYPE = {"socks4": ProxyType.SOCKS4, "socks5": ProxyType.SOCKS5}


class Gateway:
    def __init__(self):
        self.server = None
        self.cfg = {"port": 8899, "protocol": "", "country": "", "https_only": False, "max_latency": 0,
                    "sticky_sec": 0, "retries": 3, "timeout": 10}
        self.pool = []
        self.pool_ts = 0
        self.penalty = {}          # key -> until timestamp
        self.sticky = None         # (proxy, until)
        self.stats = {"running": False, "port": None, "requests": 0, "ok": 0, "failed": 0, "active": 0,
                      "bytes_up": 0, "bytes_down": 0, "started": None, "last_proxy": None, "pool_size": 0}
        self.events = collections.deque(maxlen=30)
        self.pool_fn = None

    # ---------- lifecycle ----------
    async def start(self, pool_fn, cfg):
        if self.server:
            await self.stop()
        self.cfg.update({k: v for k, v in cfg.items() if k in self.cfg})
        self.pool_fn = pool_fn
        self.refresh_pool(force=True)
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", int(self.cfg["port"]))
        self.stats.update(running=True, port=int(self.cfg["port"]), started=time.time(), requests=0, ok=0, failed=0,
                          active=0, bytes_up=0, bytes_down=0, last_proxy=None)
        self.log(f"gateway listening on 127.0.0.1:{self.cfg['port']} with {len(self.pool)} proxies")

    async def stop(self):
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 3)
            except Exception:
                pass
            self.server = None
        self.stats.update(running=False, active=0)
        self.log("gateway stopped")

    def log(self, msg):
        self.events.append({"t": time.time(), "msg": msg})

    def snapshot(self):
        return {**self.stats, "cfg": self.cfg, "events": list(self.events), "pool_size": len(self.pool)}

    # ---------- proxy selection ----------
    def refresh_pool(self, force=False):
        if force or time.time() - self.pool_ts > 30:
            try:
                self.pool = self.pool_fn(self.cfg) or []
            except Exception as e:  # noqa
                self.log(f"pool refresh failed: {e}")
            self.pool_ts = time.time()
            self.stats["pool_size"] = len(self.pool)

    def pick(self):
        self.refresh_pool()
        now = time.time()
        if self.cfg["sticky_sec"] and self.sticky and self.sticky[1] > now and self.penalty.get(self._key(self.sticky[0]), 0) < now:
            return self.sticky[0]
        cands = [p for p in self.pool if self.penalty.get(self._key(p), 0) < now]
        if not cands:
            cands = self.pool
        if not cands:
            return None
        p = random.choice(cands)
        if self.cfg["sticky_sec"]:
            self.sticky = (p, now + int(self.cfg["sticky_sec"]))
        return p

    @staticmethod
    def _key(p):
        return f"{p['protocol']}://{p['ip']}:{p['port']}"

    def penalise(self, p, sec=90):
        self.penalty[self._key(p)] = time.time() + sec

    # ---------- upstream connections ----------
    async def open_upstream(self, up, host, port, plain_http_head=None):
        """Return (reader, writer) to `host:port` through upstream proxy `up`.
        For plain HTTP requests via an HTTP upstream we connect to the upstream itself and let it proxy the
        absolute-URI request (plain_http_head is written by the caller)."""
        t = self.cfg["timeout"]
        auth = ""
        if up.get("username"):
            auth = "Proxy-Authorization: Basic " + base64.b64encode(f"{up['username']}:{up.get('password') or ''}".encode()).decode() + "\r\n"
        if up["protocol"] == "http":
            r, w = await asyncio.wait_for(asyncio.open_connection(up["ip"], up["port"]), t)
            if plain_http_head is not None:
                return r, w, auth
            w.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n".encode())
            await w.drain()
            line = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), t)
            if b" 200" not in line.split(b"\r\n")[0]:
                w.close()
                raise ConnectionError("upstream CONNECT refused: " + line.split(b"\r\n")[0].decode(errors="replace")[:60])
            return r, w, auth
        proxy = Proxy(PTYPE[up["protocol"]], host=up["ip"], port=up["port"], username=up.get("username") or None,
                      password=up.get("password") or None, rdns=True)
        sock = await asyncio.wait_for(proxy.connect(dest_host=host, dest_port=port), t)
        r, w = await asyncio.open_connection(sock=sock)
        return r, w, ""

    # ---------- request handling ----------
    async def handle(self, reader, writer):
        self.stats["requests"] += 1
        self.stats["active"] += 1
        up = None
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            first = head.split(b"\r\n")[0].decode(errors="replace")
            parts = first.split(" ")
            if len(parts) < 3:
                raise ValueError("bad request line")
            method, target, version = parts[0], parts[1], parts[2]
            if method.upper() == "CONNECT":
                host, _, port = target.rpartition(":")
                port = int(port or 443)
                plain = None
            else:
                u = urlsplit(target)
                if not u.hostname:
                    writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                host, port = u.hostname, u.port or 80
                path = (u.path or "/") + (("?" + u.query) if u.query else "")
                plain = (first, path, head)
            ur = uw = None
            for _ in range(int(self.cfg["retries"])):
                up = self.pick()
                if not up:
                    break
                try:
                    if plain and up["protocol"] == "http":
                        ur, uw, auth = await self.open_upstream(up, host, port, plain_http_head=head)
                        hdr = self._rewrite_head(head, None, auth)
                    else:
                        ur, uw, auth = await self.open_upstream(up, host, port)
                        hdr = self._rewrite_head(head, plain[1], "") if plain else None
                    break
                except Exception as e:  # noqa
                    self.penalise(up)
                    self.log(f"{self._key(up)} failed for {host}: {str(e)[:60]}")
                    ur = uw = None
            if not uw:
                self.stats["failed"] += 1
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            self.stats["last_proxy"] = self._key(up)
            self.stats["ok"] += 1
            if plain:
                uw.write(hdr)
            else:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await asyncio.gather(self._pipe(reader, uw, "up"), self._pipe(ur, writer, "down"))
        except Exception:
            pass
        finally:
            self.stats["active"] -= 1
            try:
                writer.close()
            except Exception:
                pass

    @staticmethod
    def _rewrite_head(head, origin_path, auth):
        lines = head.decode(errors="replace").split("\r\n")
        if origin_path:
            m, _, v = lines[0].split(" ", 2)
            lines[0] = f"{m} {origin_path} {v}"
        out = [lines[0]]
        for ln in lines[1:]:
            low = ln.lower()
            if low.startswith(("proxy-connection:", "connection:", "keep-alive:")) or not ln:
                continue
            out.append(ln)
        out.append("Connection: close")
        if auth:
            out.append(auth.strip())
        return ("\r\n".join(out) + "\r\n\r\n").encode()

    async def _pipe(self, r, w, direction):
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                self.stats["bytes_up" if direction == "up" else "bytes_down"] += len(data)
                w.write(data)
                await w.drain()
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass


GATEWAY = Gateway()
