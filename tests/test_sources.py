import json

import sources
from sources import (discovered_source, normalize_url, parse_geonode_json, parse_text, parse_text_auth, parse_url_list,
                     source_key)


def test_parse_text_plain_and_scheme():
    body = "1.2.3.4:8080\nsocks5://5.6.7.8:1080\n  http://9.9.9.9:3128 extra text\n"
    out = parse_text(body, {})
    assert (("1.2.3.4", 8080, None, None) in out)
    assert (("5.6.7.8", 1080, "socks5", None) in out)
    assert (("9.9.9.9", 3128, "http", None) in out)


def test_parse_text_rejects_private_and_bad_ports():
    body = "10.0.0.1:8080\n192.168.1.1:80\n127.0.0.1:9\n1.2.3.4:70000\n1.2.3.4:0\n8.8.8.8:53"
    out = parse_text(body, {})
    assert out == [("8.8.8.8", 53, None, None)]


def test_parse_text_auth_both_forms():
    body = "http://user:pw@1.2.3.4:8080\n5.6.7.8:1080:alice:s3cret\n9.9.9.9:80"
    out = parse_text_auth(body)
    assert ("1.2.3.4", 8080, "http", "user", "pw") in out
    assert ("5.6.7.8", 1080, None, "alice", "s3cret") in out
    assert any(r[:2] == ("9.9.9.9", 80) and r[3] is None for r in out)


def test_parse_geonode_json_expands_protocols():
    body = json.dumps({"data": [{"ip": "1.2.3.4", "port": "8080", "protocols": ["http", "https"], "country": "US"},
                                {"ip": "10.0.0.1", "port": "80", "protocols": ["socks5"]}]})
    out = parse_geonode_json(body, {})
    protos = {r[2] for r in out}
    assert {r[0] for r in out} == {"1.2.3.4"}            # private address dropped
    assert protos == {"http"} or protos == {"http", "https"}
    assert all(r[3] == "US" for r in out)


def test_normalize_url_github_styles_collapse():
    a = normalize_url("https://github.com/user/repo/raw/main/proxies/http.txt")
    b = normalize_url("https://raw.githubusercontent.com/user/repo/refs/heads/main/proxies/http.txt")
    c = normalize_url("https://raw.githubusercontent.com/user/repo/main/proxies/http.txt,,SpaceURL")
    assert a == b == c == "https://raw.githubusercontent.com/user/repo/main/proxies/http.txt"
    assert source_key(a.upper()) == source_key(a)


def test_parse_url_list_dedupes_and_ignores_comments():
    body = "# list\nhttps://example.com/a.txt\nnot a url\nhttps://example.com/a.txt/\nhttp://example.org/b\n"
    assert parse_url_list(body) == ["https://example.com/a.txt", "http://example.org/b"]


def test_discovered_source_is_stable_and_named():
    d1 = discovered_source("https://raw.githubusercontent.com/user/repo/main/http.txt", "http", "gfpcom")
    d2 = discovered_source("https://github.com/user/repo/raw/main/http.txt", "http", "gfpcom")
    assert d1["id"] == d2["id"] and d1["id"].startswith("m")
    assert d1["name"] == "user/repo http.txt"
    assert d1["group"] == "discovered" and d1["protocol"] == "http"


def test_static_source_registry_is_consistent():
    ids = [s["id"] for s in sources.SOURCES]
    assert len(ids) == len(set(ids)), "duplicate source ids"
    for s in sources.SOURCES:
        assert s["parser"] in sources.PARSERS, s["name"]
        assert s["protocol"] in ("http", "socks4", "socks5", "mixed"), s["name"]
        assert s["url"].startswith("http"), s["name"]
