import asyncio
import base64

from conftest import fake_socks5_proxy, free_port, http_target, run
from gateway import Gateway


def test_rewrite_head_strips_hop_headers_and_uses_origin_path():
    head = b"GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic x\r\nAccept: */*\r\n\r\n"
    out = Gateway._rewrite_head(head, "/a?b=1", "").decode()
    lines = out.split("\r\n")
    assert lines[0] == "GET /a?b=1 HTTP/1.1"
    assert "Accept: */*" in lines and "Host: example.com" in lines and "Connection: close" in lines
    assert not any(l.lower().startswith(("proxy-", "keep-alive")) for l in lines)


def test_authorised_checks_basic_credentials():
    g = Gateway()
    assert g._authorised(b"GET / HTTP/1.1\r\n\r\n")                    # no auth configured
    g.cfg.update(auth_user="u", auth_pass="p")
    tok = base64.b64encode(b"u:p").decode()
    assert g._authorised(f"GET / HTTP/1.1\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode())
    assert not g._authorised(b"GET / HTTP/1.1\r\nProxy-Authorization: Basic bad\r\n\r\n")
    assert not g._authorised(b"GET / HTTP/1.1\r\n\r\n")


def test_weight_prefers_success_and_reliability():
    g = Gateway()
    good = {"protocol": "http", "ip": "1.1.1.1", "port": 1, "gw_ok": 20, "gw_fail": 0, "latency_ms": 500}
    bad = {"protocol": "http", "ip": "2.2.2.2", "port": 1, "gw_ok": 2, "gw_fail": 20, "latency_ms": 500}
    rel = {**good, "ip": "3.3.3.3", "reliable": 1}
    assert g.weight(good) > g.weight(bad) * 5
    assert g.weight(rel) > g.weight(good)
    g.record(good, False)
    assert g.penalty[Gateway._key(good)] > 0 and g.pending[Gateway._key(good)] == (0, 1)


async def _start_all(auth_user="", auth_pass=""):
    target = await asyncio.start_server(http_target, "127.0.0.1", 0)
    tport = target.sockets[0].getsockname()[1]
    ups = await asyncio.start_server(fake_socks5_proxy, "127.0.0.1", 0)
    uport = ups.sockets[0].getsockname()[1]
    g = Gateway()
    pool = [{"protocol": "socks5", "ip": "127.0.0.1", "port": uport, "gw_ok": 0, "gw_fail": 0, "latency_ms": 10}]
    cfg = {"port": free_port(), "socks_port": free_port(), "bind": "127.0.0.1", "auth_user": auth_user, "auth_pass": auth_pass,
           "retries": 2, "timeout": 5, "health_interval": 3600}
    await g.start(lambda c: pool, cfg)
    return g, target, ups, tport


async def _stop_all(g, *servers):
    await g.stop()
    for s in servers:
        s.close()


def _socks5_request(tport):
    return b"\x05\x01\x00\x01\x7f\x00\x00\x01" + tport.to_bytes(2, "big")


def test_socks5_listener_tunnels_through_pool():
    async def main():
        g, target, ups, tport = await _start_all()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["socks_port"])
            w.write(b"\x05\x01\x00"); await w.drain()
            assert await r.readexactly(2) == b"\x05\x00"
            w.write(_socks5_request(tport)); await w.drain()
            assert (await r.readexactly(10))[:2] == b"\x05\x00"
            w.write(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"); await w.drain()
            body = await asyncio.wait_for(r.read(4096), 5)
            assert b"Microsoft Connect Test" in body
            w.close()
            await asyncio.sleep(0.2)
            assert g.stats["ok"] == 1 and g.stats["failed"] == 0
            assert g.stats["socks_port"] == g.cfg["socks_port"]
        finally:
            await _stop_all(g, target, ups)
    run(main())


def test_socks5_listener_enforces_username_password():
    async def main():
        g, target, ups, tport = await _start_all("alice", "secret")
        try:
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["socks_port"])
            w.write(b"\x05\x01\x00"); await w.drain()                 # offers no-auth only
            assert await r.readexactly(2) == b"\x05\xff"
            w.close()
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["socks_port"])
            w.write(b"\x05\x02\x00\x02"); await w.drain()
            assert await r.readexactly(2) == b"\x05\x02"
            w.write(b"\x01\x05alice\x06secret"); await w.drain()
            assert await r.readexactly(2) == b"\x01\x00"
            w.write(_socks5_request(tport)); await w.drain()
            assert (await r.readexactly(10))[:2] == b"\x05\x00"
            w.write(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"); await w.drain()
            assert b"Microsoft Connect Test" in await asyncio.wait_for(r.read(4096), 5)
            w.close()
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["socks_port"])
            w.write(b"\x05\x01\x02\x01\x05alice\x03bad"); await w.drain()
            assert await r.readexactly(2) == b"\x05\x02"
            assert await r.readexactly(2) == b"\x01\x01"
            w.close()
        finally:
            await _stop_all(g, target, ups)
    run(main())


def test_http_listener_connect_and_407():
    async def main():
        g, target, ups, tport = await _start_all("u", "p")
        try:
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["port"])
            w.write(f"CONNECT 127.0.0.1:{tport} HTTP/1.1\r\nHost: x\r\n\r\n".encode()); await w.drain()
            assert (await r.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 407")
            w.close()
            tok = base64.b64encode(b"u:p").decode()
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["port"])
            w.write(f"CONNECT 127.0.0.1:{tport} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode()); await w.drain()
            assert (await r.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
            w.write(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"); await w.drain()
            assert b"Microsoft Connect Test" in await asyncio.wait_for(r.read(4096), 5)
            w.close()
        finally:
            await _stop_all(g, target, ups)
    run(main())


def test_dead_upstream_yields_502_and_penalty():
    async def main():
        g = Gateway()
        dead = {"protocol": "socks5", "ip": "127.0.0.1", "port": free_port(), "gw_ok": 0, "gw_fail": 0}
        await g.start(lambda c: [dead], {"port": free_port(), "socks_port": 0, "bind": "127.0.0.1", "retries": 2, "timeout": 2, "health_interval": 3600})
        try:
            r, w = await asyncio.open_connection("127.0.0.1", g.cfg["port"])
            w.write(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: x\r\n\r\n"); await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)).startswith(b"HTTP/1.1 502")
            w.close()
            assert g.stats["failed"] == 1 and g.pending[Gateway._key(dead)] == (0, 2)
            assert g.stats["socks_port"] is None
        finally:
            await g.stop()
    run(main())
