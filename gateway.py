"""Local rotating proxy gateway.

Listens on <bind>:<port> as a plain HTTP proxy (absolute-URI requests and CONNECT). Every incoming
connection is forwarded through one of the live proxies in the database (HTTP, SOCKS4 or SOCKS5
upstream). Selection is weighted by each proxy's observed success rate in this gateway (plus the
success history stored in the database), failed upstreams are retried and penalised, connections
that open a tunnel but then deliver nothing count as failures, and a background health loop
re-verifies pool members and drops the ones that stopped working.

Point any app at http://127.0.0.1:<port> and it gets rotation for free:
    curl -x http://127.0.0.1:8899 https://api.ipify.org
A SOCKS5 listener on <socks_port> (default 8898) serves the same pool for apps that expect SOCKS:
    curl -x socks5h://127.0.0.1:8898 https://api.ipify.org
Bind to 0.0.0.0 to share it on the LAN (set a username/password when you do).
"""
import asyncio
import base64
import collections
import random
import socket
import time
from urllib.parse import urlsplit

import aiohttp
from aiohttp_socks import ProxyConnector, ProxyType as AType
from python_socks import ProxyType
from python_socks.async_.asyncio import Proxy

PTYPE = {"socks4": ProxyType.SOCKS4, "socks5": ProxyType.SOCKS5}
ATYPE = {"http": AType.HTTP, "socks4": AType.SOCKS4, "socks5": AType.SOCKS5}
VERIFY_URL = ("http://www.msftconnecttest.com/connecttest.txt", "Microsoft Connect Test")


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


class Gateway:
    def __init__(self):
        self.server = None
        self.socks_server = None
        self.cfg = {"port": 8899, "socks_port": 8898, "bind": "127.0.0.1", "auth_user": "", "auth_pass": "", "protocol": "", "country": "",
                    "https_only": True, "reliable_only": False, "max_latency": 3000, "sticky_sec": 0, "retries": 3,
                    "timeout": 10, "health_interval": 60}
        self.pool = []
        self.pool_ts = 0
        self.penalty = {}            # key -> until timestamp
        self.pstats = {}             # key -> {"ok","fail","ms","last_ok","last_fail","checked"}
        self.pending = {}            # key -> (ok_delta, fail_delta) not yet flushed to the database
        self.sticky = None
        self.stats = {"running": False, "port": None, "socks_port": None, "bind": None, "requests": 0, "ok": 0, "failed": 0, "active": 0,
                      "bytes_up": 0, "bytes_down": 0, "started": None, "last_proxy": None, "pool_size": 0,
                      "health_checks": 0, "health_dropped": 0, "lan_ip": None}
        self.events = collections.deque(maxlen=40)
        self.pool_fn = None
        self.feedback_fn = None
        self.health_task = None

    # ---------- lifecycle ----------
    async def start(self, pool_fn, cfg, feedback_fn=None):
        if self.server:
            await self.stop()
        self.cfg.update({k: v for k, v in cfg.items() if k in self.cfg})
        self.pool_fn, self.feedback_fn = pool_fn, feedback_fn
        self.refresh_pool(force=True)
        bind = self.cfg["bind"] or "127.0.0.1"
        self.server = await asyncio.start_server(self.handle, bind, int(self.cfg["port"]))
        sp = int(self.cfg.get("socks_port") or 0)
        if sp:
            try:
                self.socks_server = await asyncio.start_server(self.handle_socks, bind, sp)
            except OSError as e:
                self.log(f"SOCKS5 listener could not bind port {sp}: {e}")
                sp = 0
        self.stats.update(running=True, port=int(self.cfg["port"]), socks_port=sp or None, bind=bind, started=time.time(), requests=0, ok=0,
                          failed=0, active=0, bytes_up=0, bytes_down=0, last_proxy=None, health_checks=0, health_dropped=0,
                          lan_ip=lan_ip() if bind == "0.0.0.0" else None)
        self.health_task = asyncio.create_task(self.health_loop())
        self.log(f"listening on {bind}:{self.cfg['port']} (HTTP)" + (f" and :{sp} (SOCKS5)" if sp else "") + f" with {len(self.pool)} proxies"
                 + (" (LAN, password protected)" if bind == "0.0.0.0" and self.cfg["auth_user"] else
                    " (LAN, NO PASSWORD - anyone on your network can use it)" if bind == "0.0.0.0" else ""))

    async def stop(self):
        if self.health_task:
            self.health_task.cancel()
            self.health_task = None
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 3)
            except Exception:
                pass
            self.server = None
        if self.socks_server:
            self.socks_server.close()
            try:
                await asyncio.wait_for(self.socks_server.wait_closed(), 3)
            except Exception:
                pass
            self.socks_server = None
        self.flush_feedback()
        self.stats.update(running=False, active=0)
        self.log("gateway stopped")

    def log(self, msg):
        self.events.append({"t": time.time(), "msg": msg})

    def snapshot(self):
        top = sorted(self.pstats.items(), key=lambda kv: -(kv[1]["ok"] + kv[1]["fail"]))[:12]
        return {**self.stats, "cfg": {k: v for k, v in self.cfg.items() if k != "auth_pass"}, "auth_set": bool(self.cfg["auth_pass"]),
                "events": list(self.events), "pool_size": len(self.pool), "penalised": sum(1 for v in self.penalty.values() if v > time.time()),
                "top": [{"proxy": k, **v} for k, v in top]}

    # ---------- proxy selection ----------
    def refresh_pool(self, force=False):
        if force or time.time() - self.pool_ts > 30:
            try:
                self.pool = self.pool_fn(self.cfg) or []
            except Exception as e:  # noqa
                self.log(f"pool refresh failed: {e}")
            self.pool_ts = time.time()
            self.stats["pool_size"] = len(self.pool)

    @staticmethod
    def _key(p):
        return f"{p['protocol']}://{p['ip']}:{p['port']}"

    def _stat(self, p):
        return self.pstats.setdefault(self._key(p), {"ok": 0, "fail": 0, "ms": None, "last_ok": None, "last_fail": None, "checked": 0})

    def weight(self, p):
        """Success-rate prior from the database plus what this gateway has seen. Unknown proxies start neutral."""
        st = self._stat(p)
        ok = st["ok"] + int(p.get("gw_ok") or 0)
        fail = st["fail"] + int(p.get("gw_fail") or 0)
        w = (ok + 1) / (ok + fail + 2)                       # Laplace-smoothed success rate
        if p.get("reliable"):
            w *= 1.5
        if p.get("latency_ms"):
            w *= max(0.4, 1 - p["latency_ms"] / 10000)
        return w ** 2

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
        p = random.choices(cands, weights=[self.weight(c) for c in cands], k=1)[0]
        if self.cfg["sticky_sec"]:
            self.sticky = (p, now + int(self.cfg["sticky_sec"]))
        return p

    def record(self, p, ok, ms=None, penalty=90):
        st = self._stat(p)
        if ok:
            st["ok"] += 1
            st["last_ok"] = time.time()
            if ms is not None:
                st["ms"] = int(ms if st["ms"] is None else (st["ms"] * 0.7 + ms * 0.3))
        else:
            st["fail"] += 1
            st["last_fail"] = time.time()
            self.penalty[self._key(p)] = time.time() + penalty
        d = self.pending.get(self._key(p), (0, 0))
        self.pending[self._key(p)] = (d[0] + int(ok), d[1] + int(not ok))

    def flush_feedback(self):
        if self.feedback_fn and self.pending:
            out = {}
            for k, v in self.pending.items():
                proto, rest = k.split("://", 1)
                ip, port = rest.rsplit(":", 1)
                out[(ip, int(port), proto)] = v
            try:
                self.feedback_fn(out)
            except Exception as e:  # noqa
                self.log(f"feedback flush failed: {e}")
            self.pending = {}

    # ---------- health loop ----------
    async def health_loop(self):
        try:
            while True:
                await asyncio.sleep(max(15, int(self.cfg["health_interval"])))
                self.refresh_pool(force=True)
                now = time.time()
                cands = [p for p in self.pool if self.penalty.get(self._key(p), 0) < now]
                cands.sort(key=lambda p: self._stat(p)["checked"])          # least recently verified first
                batch = cands[:15]
                if not batch:
                    continue
                results = await asyncio.gather(*(self.verify(p) for p in batch))
                dropped = 0
                for p, ok in zip(batch, results):
                    self._stat(p)["checked"] = now
                    if not ok:
                        self.record(p, False, penalty=600)
                        dropped += 1
                self.stats["health_checks"] += len(batch)
                self.stats["health_dropped"] += dropped
                if dropped:
                    self.log(f"health: {dropped} of {len(batch)} sampled proxies failed and were benched for 10 min")
                self.flush_feedback()
        except asyncio.CancelledError:
            pass

    async def verify(self, p):
        try:
            connector = ProxyConnector(proxy_type=ATYPE[p["protocol"]], host=p["ip"], port=p["port"], rdns=True,
                                       username=p.get("username") or None, password=p.get("password") or None)
            async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=self.cfg["timeout"])) as s:
                async with s.get(VERIFY_URL[0], allow_redirects=False) as r:
                    body = (await r.text(errors="replace")).strip()
                    return r.status == 200 and body == VERIFY_URL[1]
        except Exception:
            return False

    # ---------- upstream connections ----------
    async def open_upstream(self, up, host, port, plain_http_head=None):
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

    # ---------- client auth ----------
    def _authorised(self, head):
        if not self.cfg["auth_user"]:
            return True
        want = base64.b64encode(f"{self.cfg['auth_user']}:{self.cfg['auth_pass']}".encode()).decode()
        for ln in head.decode(errors="replace").split("\r\n"):
            if ln.lower().startswith("proxy-authorization:") and ln.split(None, 2)[-1].strip() == want:
                return True
        return False

    # ---------- request handling ----------
    async def handle(self, reader, writer):
        self.stats["requests"] += 1
        self.stats["active"] += 1
        up = None
        conn = {"up": 0, "down": 0, "t0": time.perf_counter()}
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            if not self._authorised(head):
                writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"gateway\"\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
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
            up, ur, uw = await self._connect_with_retries(host, port)
            if not uw:
                self.stats["failed"] += 1
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            if plain:
                uw.write(self._rewrite_head(head, plain[1], ""))
            else:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await self._relay(up, reader, writer, ur, uw, host, port, conn, plain_http=bool(plain))
        except Exception:
            pass
        finally:
            self.stats["active"] -= 1
            try:
                writer.close()
            except Exception:
                pass

    async def _connect_with_retries(self, host, port):
        """Pick a live upstream and open a tunnel to host:port through it, trying up to cfg.retries proxies.
        Always tunnels (CONNECT / SOCKS) - that is what the checker verified the upstream for; many free HTTP
        proxies refuse absolute-URI requests but accept CONNECT to port 80. Returns (proxy, reader, writer)."""
        up = None
        for _ in range(int(self.cfg["retries"])):
            up = self.pick()
            if not up:
                break
            try:
                ur, uw, _ = await self.open_upstream(up, host, port)
                self.stats["last_proxy"] = self._key(up)
                return up, ur, uw
            except Exception as e:  # noqa
                self.record(up, False)
                self.log(f"{self._key(up)} failed for {host}: {str(e)[:60]}")
        return up, None, None

    async def _relay(self, up, reader, writer, ur, uw, host, port, conn, plain_http=False):
        """Pipe both directions until either side closes, then judge the upstream by what came back."""
        conn["expect_tls"] = (not plain_http and port == 443)
        await asyncio.gather(self._pipe(reader, uw, "up", conn), self._pipe(ur, writer, "down", conn, expect_http=plain_http))
        # post-tunnel verdict: the client sent data but nothing came back -> the upstream is broken
        if conn["down"] == 0 and (conn["up"] > 0 or plain_http) or conn.get("bad_http"):
            self.stats["failed"] += 1
            self.record(up, False)
            self.log(f"{self._key(up)} opened but returned nothing for {host}")
        else:
            self.stats["ok"] += 1
            self.record(up, True, (time.perf_counter() - conn["t0"]) * 1000)

    # ---------- SOCKS5 listener (RFC 1928, username/password auth RFC 1929, CONNECT only) ----------
    async def handle_socks(self, reader, writer):
        self.stats["requests"] += 1
        self.stats["active"] += 1
        conn = {"up": 0, "down": 0, "t0": time.perf_counter()}
        try:
            ver, n = await asyncio.wait_for(reader.readexactly(2), 15)
            if ver != 5:
                return
            methods = await reader.readexactly(n)
            if self.cfg["auth_user"]:
                if 2 not in methods:
                    writer.write(b"\x05\xff")                   # no acceptable method
                    await writer.drain()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                aver, ulen = await asyncio.wait_for(reader.readexactly(2), 15)
                user = await reader.readexactly(ulen)
                plen = (await reader.readexactly(1))[0]
                pw = await reader.readexactly(plen)
                if aver != 1 or user.decode(errors="replace") != self.cfg["auth_user"] or pw.decode(errors="replace") != self.cfg["auth_pass"]:
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    return
                writer.write(b"\x01\x00")
            else:
                writer.write(b"\x05\x00")
            await writer.drain()
            ver, cmd, _rsv, atyp = await asyncio.wait_for(reader.readexactly(4), 15)
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode(errors="replace")
            elif atyp == 4:
                await reader.readexactly(16)
                writer.write(b"\x05\x08\x00\x01" + b"\x00" * 6)   # address type not supported (upstreams are IPv4 proxies)
                await writer.drain()
                return
            else:
                return
            port = int.from_bytes(await reader.readexactly(2), "big")
            if cmd != 1:
                writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)       # command not supported (no BIND / UDP)
                await writer.drain()
                return
            up, ur, uw = await self._connect_with_retries(host, port)
            if not uw:
                self.stats["failed"] += 1
                writer.write(b"\x05\x01\x00\x01" + b"\x00" * 6)       # general failure
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
            await writer.drain()
            await self._relay(up, reader, writer, ur, uw, host, port, conn)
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
            if low.startswith(("proxy-connection:", "connection:", "keep-alive:", "proxy-authorization:")) or not ln:
                continue
            out.append(ln)
        out.append("Connection: close")
        if auth:
            out.append(auth.strip())
        return ("\r\n".join(out) + "\r\n\r\n").encode()

    async def _pipe(self, r, w, direction, conn, expect_http=False):
        first = True
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                if first and direction == "down":
                    if expect_http and not data.startswith(b"HTTP/"):
                        conn["bad_http"] = True          # plain HTTP request answered with something that is not HTTP
                    elif conn.get("expect_tls") and data[:1] != b"":
                        conn["bad_http"] = True          # CONNECT to :443 answered with something that is not a TLS handshake
                first = False
                conn[direction] += len(data)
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
