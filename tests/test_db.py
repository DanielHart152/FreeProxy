import json
import time


def seed(db, ip="1.2.3.4", port=8080, proto="http", alive=0, sources=("A",)):
    db.upsert_candidates({(ip, port, proto): {"sources": set(sources), "cc": None}}, set())
    if alive:
        db.save_check_results([res(ip, port, proto, True)])


def res(ip, port, proto, alive, error=None):
    return {"ip": ip, "port": port, "protocol": proto, "alive": alive, "latency_ms": 900 if alive else None,
            "exit_ip": ip if alive else None, "anonymity": "elite" if alive else None, "https_ok": 1 if alive else None,
            "error": error, "judge": "j", "verified": 1 if alive else None}


def row(db, ip="1.2.3.4", port=8080, proto="http"):
    return db.get_proxy(ip, port, proto)


def test_upsert_merges_sources_and_scores(tmp_db):
    db = tmp_db
    db.upsert_candidates({("1.2.3.4", 8080, "http"): {"sources": {"A"}, "cc": "US"}}, set())
    db.upsert_candidates({("1.2.3.4", 8080, "http"): {"sources": {"A", "B"}, "cc": None}}, {"B"})
    r = row(db)
    assert json.loads(r["sources"]) == ["A", "B"] and r["source_count"] == 2
    assert r["score"] == 2 + 3                     # verified source bonus
    assert r["country_code"] == "US"               # earlier country kept


def test_grace_rule_keeps_one_timeout_then_kills(tmp_db):
    db = tmp_db
    seed(db, alive=1)
    db.save_check_results([res("1.2.3.4", 8080, "http", False, "timeout (after 3 judges)")])
    r = row(db)
    assert r["alive"] == 1 and r["degraded"] == 1 and r["fail_count"] == 1 and r["latency_ms"] == 900
    assert db.save_check_results.last_graced == 1
    db.save_check_results([res("1.2.3.4", 8080, "http", False, "timeout (after 3 judges)")])
    r = row(db)
    assert r["alive"] == 0 and r["degraded"] == 0 and r["fail_count"] == 2
    # history recorded the real results both times
    assert [h for h in db.CON.execute("SELECT alive FROM checks ORDER BY ts")] and \
        [x[0] for x in db.CON.execute("SELECT alive FROM checks ORDER BY rowid")] == [1, 0, 0]


def test_grace_rule_not_for_non_timeout_or_new_proxies(tmp_db):
    db = tmp_db
    seed(db, alive=1)
    db.save_check_results([res("1.2.3.4", 8080, "http", False, "[Errno 10061] refused")])
    assert row(db)["alive"] == 0
    seed(db, ip="5.6.7.8")                                            # never alive
    db.save_check_results([res("5.6.7.8", 8080, "http", False, "timeout")])
    assert row(db, "5.6.7.8")["alive"] == 0 and row(db, "5.6.7.8")["degraded"] == 0


def test_tcp_dead_marking_skips_live_rows_of_other_protocols(tmp_db):
    db = tmp_db
    seed(db, proto="socks5", alive=1)
    seed(db, proto="http")
    db.mark_tcp_dead([("1.2.3.4", 8080)])
    assert row(db, proto="socks5")["alive"] == 1 and row(db, proto="socks5")["fail_count"] == 0
    assert row(db, proto="http")["alive"] == 0 and row(db, proto="http")["error"].startswith("tcp:")


def test_prune_quarantines_and_upsert_skips(tmp_db):
    db = tmp_db
    seed(db)
    for _ in range(3):
        db.save_check_results([res("1.2.3.4", 8080, "http", False, "timeout")])
    assert db.prune_dead(3, quarantine_days=1) == 1
    assert row(db) is None
    db.upsert_candidates({("1.2.3.4", 8080, "http"): {"sources": {"A"}, "cc": None}}, set())
    assert db.upsert_candidates.last_skipped == 1 and row(db) is None
    # quarantine expires
    db.CON.execute("UPDATE dead_cache SET until = ?", (time.time() - 1,)); db.CON.commit()
    db.upsert_candidates({("1.2.3.4", 8080, "http"): {"sources": {"A"}, "cc": None}}, set())
    assert row(db) is not None


def test_reliability_needs_history_uptime_and_age(tmp_db):
    db = tmp_db
    seed(db, alive=1)
    now = time.time()
    db.CON.execute("DELETE FROM checks")
    # 10 checks over the last 23 hours, all alive -> reliable
    db.CON.executemany("INSERT INTO checks (ip, port, protocol, ts, alive, latency_ms) VALUES (?,?,?,?,?,?)",
                       [("1.2.3.4", 8080, "http", now - h * 3600, 1, 900) for h in range(23, 0, -2)])
    db.CON.commit()
    assert db.update_reliability() == 1
    r = row(db)
    assert r["reliable"] == 1 and r["uptime_24h"] == 1.0 and r["checks_24h"] >= 3
    # one failure 2 hours ago restarts the streak -> not reliable any more
    db.CON.execute("INSERT INTO checks (ip, port, protocol, ts, alive) VALUES (?,?,?,?,?)", ("1.2.3.4", 8080, "http", now - 7200, 0))
    db.CON.commit()
    assert db.update_reliability() == 0
    assert row(db)["reliable"] == 0 and row(db)["alive_since"] > now - 7200


def test_source_yield_history_and_clear(tmp_db):
    db = tmp_db
    for _ in range(6):
        db.record_source_yield([("srcA", 100, 0), ("srcB", 50, 3)])
    hist = db.source_yield_history(5)
    assert len(hist["srcA"]) == 6 and all(l == 0 for _, l in hist["srcA"])
    assert hist["srcB"][0] == (50, 3)
    db.clear_source_yield(["srcA"])
    assert "srcA" not in db.source_yield_history(1)


def test_stats_and_export_rows_reflect_state(tmp_db):
    db = tmp_db
    seed(db, alive=1)
    seed(db, ip="5.6.7.8", proto="socks5")
    s = db.stats()
    assert s["alive"] == 1 and s["total"] == 2
    rows = db.export_rows(None, True, False, None, None, False)
    assert [r["ip"] for r in rows] == ["1.2.3.4"]
    assert db.random_alive(n=5)[0]["ip"] == "1.2.3.4"
