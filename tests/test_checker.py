import asyncio

import checker
from checker import judge_result, proto_probe
from conftest import echo_server, fake_socks4_proxy, fake_socks5_proxy, free_port, http_target, make_http_proxy, run

AZENV = "REMOTE_ADDR = {exit}\nREQUEST_METHOD = GET\n{extra}"


def test_judge_result_elite_anonymous_transparent():
    own = "203.0.113.9"
    assert judge_result("azenv", AZENV.format(exit="1.2.3.4", extra=""), own) == ("1.2.3.4", "elite")
    assert judge_result("azenv", AZENV.format(exit="1.2.3.4", extra="HTTP_VIA = 1.1 squid"), own) == ("1.2.3.4", "anonymous")
    assert judge_result("azenv", AZENV.format(exit="1.2.3.4", extra=f"HTTP_X_FORWARDED_FOR = {own}"), own) == ("1.2.3.4", "transparent")
    assert judge_result("azenv", "<html>Attention Required! Cloudflare</html>", own) == (None, None)


async def _serve(handler):
    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_proto_probe_socks5_and_socks4():
    async def main():
        s5, p5 = await _serve(fake_socks5_proxy)
        s4, p4 = await _serve(fake_socks4_proxy)
        try:
            assert await proto_probe("127.0.0.1", p5, "socks5", 3) is True
            assert await proto_probe("127.0.0.1", p4, "socks4", 3) is True
            assert await proto_probe("127.0.0.1", p5, "socks4", 3) is False     # wrong protocol claimed
        finally:
            s5.close(); s4.close()
    run(main())


def test_proto_probe_http_requires_connect_and_real_content():
    async def main():
        tgt, tp = await _serve(http_target)
        hp, pp = await _serve(make_http_proxy(tp))
        echo, ep = await _serve(echo_server)
        try:
            assert await proto_probe("127.0.0.1", pp, "http", 3) is True
            assert await proto_probe("127.0.0.1", ep, "http", 3) is False       # echo honeypot is not a proxy
            assert await proto_probe("127.0.0.1", ep, "socks5", 3) is False
        finally:
            tgt.close(); hp.close(); echo.close()
    run(main())


def test_proto_probe_closed_port_is_false():
    p = free_port()
    assert run(proto_probe("127.0.0.1", p, "socks5", 2)) is False


def test_connect_retry_gives_up_on_closed_port_quickly():
    p = free_port()

    async def main():
        try:
            await checker.connect_retry("127.0.0.1", p, 2, attempts=2)
        except (OSError, asyncio.TimeoutError):      # Windows retries the SYN, so a closed local port can time out
            return True
        return False
    assert run(main()) is True
