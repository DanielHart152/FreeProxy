"""Shared fixtures: a throw-away SQLite database and small local fake servers."""
import asyncio
import os
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# keep the aiohttp C helpers off, exactly like the server does
for k in ("AIOHTTP_NO_EXTENSIONS", "MULTIDICT_NO_EXTENSIONS", "YARL_NO_EXTENSIONS", "FROZENLIST_NO_EXTENSIONS", "PROPCACHE_NO_EXTENSIONS"):
    os.environ.setdefault(k, "1")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def tmp_db(tmp_path):
    """Point the db module at a fresh database file for the duration of one test."""
    import db
    old = db.DB_PATH
    db.DB_PATH = tmp_path / "test.db"
    db._local.con = None
    db.init().close()
    yield db
    try:
        db.CON.close()
    except Exception:
        pass
    db._local.con = None
    db.DB_PATH = old


def run(coro):
    """Run a coroutine on a fresh event loop (works without pytest-asyncio)."""
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    return asyncio.run(coro)


# ---------------------------------------------------------------- fake servers
async def http_target(reader, writer):
    """Minimal origin server: answers any request with a known body."""
    try:
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        body = b"Microsoft Connect Test"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


async def _pipe(r, w):
    try:
        while True:
            d = await r.read(65536)
            if not d:
                break
            w.write(d)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def fake_socks5_proxy(reader, writer):
    """A real (tiny) SOCKS5 proxy: no-auth, CONNECT to IPv4 or domain targets."""
    try:
        ver, n = await reader.readexactly(2)
        await reader.readexactly(n)
        writer.write(b"\x05\x00")
        await writer.drain()
        _, cmd, _, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntoa(await reader.readexactly(4))
        else:
            ln = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(ln)).decode()
        port = int.from_bytes(await reader.readexactly(2), "big")
        tr, tw = await asyncio.open_connection(host, port)
        writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
        await writer.drain()
        await asyncio.gather(_pipe(reader, tw), _pipe(tr, writer))
    except Exception:
        pass
    finally:
        writer.close()


async def fake_socks4_proxy(reader, writer):
    """Answers any SOCKS4 CONNECT with 'granted' and then closes (enough for the handshake probe)."""
    try:
        await reader.readexactly(9)
        writer.write(b"\x00\x5a" + b"\x00" * 6)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


def make_http_proxy(target_port):
    """An HTTP proxy that accepts CONNECT and tunnels to the local target regardless of the requested host."""
    async def handler(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            if not head.startswith(b"CONNECT"):
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                await writer.drain()
                return
            tr, tw = await asyncio.open_connection("127.0.0.1", target_port)
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(_pipe(reader, tw), _pipe(tr, writer))
        except Exception:
            pass
        finally:
            writer.close()
    return handler


async def echo_server(reader, writer):
    """Not a proxy at all: echoes whatever it receives (an 'echo honeypot')."""
    await _pipe(reader, writer)
