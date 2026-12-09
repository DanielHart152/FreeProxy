"""SQLite storage for proxies, source stats and run history."""
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

# Everything the app writes (database, settings, discovered sources, exports) lives here. Set DATA_DIR to a
# persistent disk when the code directory is ephemeral (hosted deployments).
DATA_DIR = Path(os.environ.get("DATA_DIR") or Path(__file__).parent)
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "proxies.db"
_lock = threading.Lock()


def connect():
    con = sqlite3.connect(DB_PATH, timeout=60)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=60000")
    return con


_local = threading.local()


class _PerThreadConnection:
    """One sqlite3 connection per thread. Sharing a single connection between the event-loop thread and worker
    threads (check_same_thread=False) corrupted the heap under load on CPython 3.10: prepared statements are
    finalised from whichever thread happens to garbage-collect them. Thread-local connections + WAL are safe."""

    def _con(self):
        con = getattr(_local, "con", None)
        if con is None:
            con = _local.con = connect()
        return con

    def __getattr__(self, name):
        return getattr(self._con(), name)


CON = _PerThreadConnection()


def init():
    con = connect()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS proxies (
        ip TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL,
        sources TEXT DEFAULT '[]', source_count INTEGER DEFAULT 0, score REAL DEFAULT 0,
        first_seen REAL, last_seen REAL, last_checked REAL,
        alive INTEGER DEFAULT 0, latency_ms INTEGER, exit_ip TEXT, anonymity TEXT,
        https_ok INTEGER, error TEXT, fail_count INTEGER DEFAULT 0, ok_count INTEGER DEFAULT 0,
        country_code TEXT, country TEXT, city TEXT, isp TEXT,
        PRIMARY KEY (ip, port, protocol)
    );
    CREATE INDEX IF NOT EXISTS idx_alive ON proxies(alive, latency_ms);
    CREATE INDEX IF NOT EXISTS idx_checked ON proxies(last_checked);
    CREATE INDEX IF NOT EXISTS idx_score ON proxies(score);
    CREATE TABLE IF NOT EXISTS source_stats (
        id TEXT PRIMARY KEY, name TEXT, url TEXT, grp TEXT, protocol TEXT,
        last_count INTEGER, last_error TEXT, last_ms INTEGER, last_fetch REAL,
        ok_runs INTEGER DEFAULT 0, fail_runs INTEGER DEFAULT 0, alive_contrib INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS source_yield (
        id TEXT NOT NULL, ts REAL NOT NULL, parsed INTEGER, live INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_yield ON source_yield(id, ts);
    CREATE TABLE IF NOT EXISTS runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, started REAL, finished REAL,
        fetched INTEGER, new_proxies INTEGER, checked INTEGER, alive INTEGER, notes TEXT
    );
    CREATE TABLE IF NOT EXISTS checks (
        ip TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, ts REAL NOT NULL,
        alive INTEGER NOT NULL, latency_ms INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_checks_key ON checks(ip, port, protocol, ts);
    CREATE INDEX IF NOT EXISTS idx_checks_ts ON checks(ts);
    CREATE TABLE IF NOT EXISTS dead_cache (
        ip TEXT NOT NULL, port INTEGER NOT NULL, until REAL NOT NULL, PRIMARY KEY (ip, port)
    );
    CREATE TABLE IF NOT EXISTS geo_cache (
        ip TEXT PRIMARY KEY, country_code TEXT, country TEXT, city TEXT, isp TEXT, ts REAL
    );
    """)
    con.commit()
    # migrations for older databases
    cols = {r[1] for r in con.execute("PRAGMA table_info(proxies)")}
    for col, typ in (("asn", "TEXT"), ("hosting", "INTEGER"), ("mobile", "INTEGER"), ("check_count", "INTEGER DEFAULT 0"),
                     ("timezone", "TEXT"), ("judge", "TEXT"), ("username", "TEXT"), ("password", "TEXT"),
                     ("speed_kbps", "INTEGER"), ("speed_ts", "REAL"), ("verified", "INTEGER"),
                     ("uptime_24h", "REAL"), ("checks_24h", "INTEGER"), ("alive_since", "REAL"),
                     ("reliable", "INTEGER DEFAULT 0"), ("gw_ok", "INTEGER DEFAULT 0"), ("gw_fail", "INTEGER DEFAULT 0"),
                     ("degraded", "INTEGER DEFAULT 0")):
        if col not in cols:
            con.execute(f"ALTER TABLE proxies ADD COLUMN {col} {typ}")
    con.execute("UPDATE proxies SET check_count = ok_count + fail_count WHERE check_count = 0 AND last_checked IS NOT NULL")
    con.commit()
    return con


init().close()


def upsert_candidates(merged, verified_names):
    """merged: {(ip,port,proto): {'sources': set, 'cc': str|None}} -> returns number of new rows."""
    now = time.time()
    new = skipped = 0
    with _lock:
        cur = CON.cursor()
        cur.execute("BEGIN")
        cur.execute("DELETE FROM dead_cache WHERE until < ?", (now,))
        dead = {(r[0], r[1]) for r in cur.execute("SELECT ip, port FROM dead_cache")}   # plain tuples: sqlite3.Row never equals a tuple
        for (ip, port, proto), rec in merged.items():
            if (ip, port) in dead:
                skipped += 1          # quarantined: proved dead recently, do not re-add from bulk dumps
                continue
            srcs = sorted(rec["sources"])
            n = len(srcs)
            score = n + (3 if any(s in verified_names for s in srcs) else 0)
            cur.execute("SELECT 1 FROM proxies WHERE ip=? AND port=? AND protocol=?", (ip, port, proto))
            if cur.fetchone():
                cur.execute("""UPDATE proxies SET sources=?, source_count=?, score=?, last_seen=?,
                               country_code=COALESCE(country_code, ?) WHERE ip=? AND port=? AND protocol=?""",
                            (json.dumps(srcs), n, score, now, rec["cc"], ip, port, proto))
            else:
                new += 1
                cur.execute("""INSERT INTO proxies (ip, port, protocol, sources, source_count, score,
                               first_seen, last_seen, country_code) VALUES (?,?,?,?,?,?,?,?,?)""",
                            (ip, port, proto, json.dumps(srcs), n, score, now, now, rec["cc"]))
        CON.commit()
    upsert_candidates.last_skipped = skipped
    return new


def save_source_stats(results):
    now = time.time()
    with _lock:
        for r in results:
            ok = 0 if r["error"] else 1
            CON.execute("""INSERT INTO source_stats (id, name, url, grp, protocol, last_count, last_error, last_ms, last_fetch, ok_runs, fail_runs)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?)
                           ON CONFLICT(id) DO UPDATE SET name=excluded.name, url=excluded.url, grp=excluded.grp, protocol=excluded.protocol,
                           last_count=excluded.last_count, last_error=excluded.last_error, last_ms=excluded.last_ms, last_fetch=excluded.last_fetch,
                           ok_runs=ok_runs+?, fail_runs=fail_runs+?""",
                        (r["id"], r["name"], r["url"], r["group"], r["protocol"], r["count"], r["error"], r["ms"], now, ok, 1 - ok, ok, 1 - ok))
        CON.commit()


def candidates_for_check(limit=0, only_unchecked=False, recheck_alive_first=True):
    """Ordered list of (ip, port, protocol): alive first (to refresh), then by score/recency."""
    q = "SELECT ip, port, protocol, username, password, alive FROM proxies "
    if only_unchecked:
        q += "WHERE last_checked IS NULL "
    q += "ORDER BY alive DESC, score DESC, last_seen DESC, last_checked ASC" if recheck_alive_first else "ORDER BY score DESC, last_seen DESC"
    if limit and limit > 0:
        q += f" LIMIT {int(limit)}"
    with _lock:
        return [tuple(r) for r in CON.execute(q)]


def mark_tcp_dead(pairs):
    """Pre-filter result: (ip, port) pairs whose port did not accept a TCP connection.
    Every protocol row for that ip:port is marked dead without a full check."""
    now = time.time()
    with _lock:
        CON.executemany("""UPDATE proxies SET last_checked=?, alive=0, latency_ms=NULL, exit_ip=NULL, anonymity=NULL,
                           https_ok=NULL, error='tcp: port closed or filtered', fail_count=fail_count+1, check_count=check_count+1
                           WHERE ip=? AND port=? AND +alive=0""", [(now, ip, port) for ip, port in pairs])
        CON.commit()


def mark_proto_dead(cands):
    """Stage-2 result: candidates whose port is open but does not speak the claimed proxy protocol."""
    now = time.time()
    with _lock:
        CON.executemany("""UPDATE proxies SET last_checked=?, alive=0, latency_ms=NULL, exit_ip=NULL, anonymity=NULL, https_ok=NULL,
                           error='not a proxy: no protocol handshake', fail_count=fail_count+1, check_count=check_count+1
                           WHERE ip=? AND port=? AND protocol=?""", [(now, c[0], c[1], c[2]) for c in cands])
        CON.commit()


def save_check_results(rows):
    """rows: list of dicts with ip, port, protocol, alive, latency_ms, exit_ip, anonymity, https_ok, error"""
    now = time.time()
    with _lock:
        # history: keep every result for proxies that were alive before or are alive now (dead->dead is noise)
        was_alive, prev_fail = {}, {}
        keys = [(r["ip"], r["port"], r["protocol"]) for r in rows]
        for i in range(0, len(keys), 400):
            chunk = keys[i:i + 400]
            q = " OR ".join(["(ip=? AND port=? AND protocol=?)"] * len(chunk))
            for row in CON.execute(f"SELECT ip, port, protocol, alive, fail_count FROM proxies WHERE {q}", [x for k in chunk for x in k]):
                was_alive[(row[0], row[1], row[2])] = row[3]
                prev_fail[(row[0], row[1], row[2])] = row[4] or 0

        def graced(r):
            """Grace rule: a proxy that passed last time and now fails only by timeout stays in the live list
            as 'degraded' for one run - free proxies swing under load minute to minute. A second failure in a row,
            or any non-timeout failure, marks it dead as usual. History still records the real result."""
            k = (r["ip"], r["port"], r["protocol"])
            return (not r["alive"] and was_alive.get(k) and prev_fail.get(k, 0) == 0
                    and (r.get("error") or "").startswith("timeout"))

        CON.executemany("INSERT INTO checks (ip, port, protocol, ts, alive, latency_ms) VALUES (?,?,?,?,?,?)",
                        [(r["ip"], r["port"], r["protocol"], now, int(r["alive"]), r.get("latency_ms")) for r in rows
                         if r["alive"] or was_alive.get((r["ip"], r["port"], r["protocol"]))])
        normal = [r for r in rows if not graced(r)]
        grace = [r for r in rows if graced(r)]
        CON.executemany("""UPDATE proxies SET last_checked=?, alive=?, latency_ms=?, exit_ip=?, anonymity=?, https_ok=?, error=?, judge=?, verified=?,
                           degraded=0, fail_count = CASE WHEN ? THEN 0 ELSE fail_count+1 END,
                           ok_count = ok_count + ?, check_count = check_count + 1
                           WHERE ip=? AND port=? AND protocol=?""",
                        [(now, int(r["alive"]), r.get("latency_ms"), r.get("exit_ip"), r.get("anonymity"), r.get("https_ok"),
                          r.get("error"), r.get("judge"), r.get("verified"), int(r["alive"]), int(r["alive"]), r["ip"], r["port"], r["protocol"]) for r in normal])
        CON.executemany("""UPDATE proxies SET last_checked=?, degraded=1, error=?, judge=?,
                           fail_count=fail_count+1, check_count=check_count+1 WHERE ip=? AND port=? AND protocol=?""",
                        [(now, "degraded: " + (r.get("error") or "timeout") + " - kept from last run", r.get("judge"), r["ip"], r["port"], r["protocol"]) for r in grace])
        CON.commit()
        save_check_results.last_graced = len(grace)


def update_reliability(window_h=24, min_checks=3, min_uptime=0.9, min_age_h=20, retention_days=7):
    """Recompute 24h uptime / alive-since / reliable flag from the checks history."""
    now = time.time()
    since = now - window_h * 3600
    with _lock:
        CON.execute("DELETE FROM checks WHERE ts < ?", (now - retention_days * 86400,))
        CON.execute("UPDATE proxies SET uptime_24h=NULL, checks_24h=0, reliable=0")
        CON.execute("""
            WITH agg AS (
                SELECT ip, port, protocol, COUNT(*) n, AVG(alive) up, MIN(ts) first_ts
                FROM checks WHERE ts >= ? GROUP BY ip, port, protocol)
            UPDATE proxies SET
                uptime_24h = (SELECT up FROM agg WHERE agg.ip=proxies.ip AND agg.port=proxies.port AND agg.protocol=proxies.protocol),
                checks_24h = COALESCE((SELECT n FROM agg WHERE agg.ip=proxies.ip AND agg.port=proxies.port AND agg.protocol=proxies.protocol), 0)
            WHERE EXISTS (SELECT 1 FROM agg WHERE agg.ip=proxies.ip AND agg.port=proxies.port AND agg.protocol=proxies.protocol)""", (since,))
        # alive_since: start of the current uninterrupted alive streak
        CON.execute("UPDATE proxies SET alive_since=NULL WHERE alive=0")
        CON.execute("""
            UPDATE proxies SET alive_since = COALESCE((
                SELECT MIN(c.ts) FROM checks c
                WHERE c.ip=proxies.ip AND c.port=proxies.port AND c.protocol=proxies.protocol AND c.alive=1
                  AND c.ts > COALESCE((SELECT MAX(d.ts) FROM checks d
                                       WHERE d.ip=proxies.ip AND d.port=proxies.port AND d.protocol=proxies.protocol AND d.alive=0), 0)
            ), alive_since, last_checked) WHERE alive=1""")
        cur = CON.execute("""UPDATE proxies SET reliable=1
                             WHERE alive=1 AND checks_24h >= ? AND uptime_24h >= ? AND alive_since <= ?""",
                          (min_checks, min_uptime, now - min_age_h * 3600))
        CON.commit()
        return cur.rowcount


def history(ip, port, protocol, limit=60):
    with _lock:
        rows = CON.execute("SELECT ts, alive, latency_ms FROM checks WHERE ip=? AND port=? AND protocol=? ORDER BY ts DESC LIMIT ?",
                           (ip, port, protocol, limit)).fetchall()
    return [dict(r) for r in reversed(rows)]


def gateway_feedback(stats):
    """stats: {(ip, port, protocol): (ok_delta, fail_delta)} -> accumulate into proxies."""
    with _lock:
        CON.executemany("UPDATE proxies SET gw_ok=gw_ok+?, gw_fail=gw_fail+? WHERE ip=? AND port=? AND protocol=?",
                        [(ok, fail, ip, port, proto) for (ip, port, proto), (ok, fail) in stats.items() if ok or fail])
        CON.commit()


def prune_dead(max_fail=3, quarantine_days=3):
    """Delete proxies dead for max_fail consecutive checks and quarantine their ip:port so the next fetch
    does not re-add them from the bulk-dump lists (they come back automatically after quarantine_days)."""
    until = time.time() + quarantine_days * 86400
    with _lock:
        CON.execute("""INSERT OR REPLACE INTO dead_cache (ip, port, until)
                       SELECT DISTINCT ip, port, ? FROM proxies WHERE alive=0 AND fail_count>=?""", (until, max_fail))
        cur = CON.execute("DELETE FROM proxies WHERE alive=0 AND fail_count>=?", (max_fail,))
        CON.commit()
        return cur.rowcount


def alive_ips_missing_geo():
    with _lock:
        return [r[0] for r in CON.execute("SELECT DISTINCT ip FROM proxies WHERE alive=1 AND (country IS NULL OR country='' OR asn IS NULL)")]


def apply_geo(rows):
    now = time.time()
    with _lock:
        CON.executemany("INSERT OR REPLACE INTO geo_cache (ip, country_code, country, city, isp, ts) VALUES (?,?,?,?,?,?)",
                        [(r["ip"], r.get("countryCode"), r.get("country"), r.get("city"), r.get("isp"), now) for r in rows])
        CON.executemany("UPDATE proxies SET country_code=?, country=?, city=?, isp=?, asn=?, hosting=?, mobile=?, timezone=? WHERE ip=?",
                        [(r.get("countryCode"), r.get("country"), r.get("city"), r.get("isp"), r.get("as"),
                          r.get("hosting"), r.get("mobile"), r.get("timezone"), r["ip"]) for r in rows])
        CON.commit()


def record_run(kind, started, fetched=0, new_proxies=0, checked=0, alive=0, notes=""):
    with _lock:
        CON.execute("INSERT INTO runs (kind, started, finished, fetched, new_proxies, checked, alive, notes) VALUES (?,?,?,?,?,?,?,?)",
                    (kind, started, time.time(), fetched, new_proxies, checked, alive, notes))
        CON.commit()


def stats():
    with _lock:
        c = CON.execute
        total = c("SELECT COUNT(*) FROM proxies").fetchone()[0]
        alive = c("SELECT COUNT(*) FROM proxies WHERE alive=1").fetchone()[0]
        checked = c("SELECT COUNT(*) FROM proxies WHERE last_checked IS NOT NULL").fetchone()[0]
        by_proto = {r[0]: r[1] for r in c("SELECT protocol, COUNT(*) FROM proxies WHERE alive=1 GROUP BY protocol")}
        by_anon = {r[0] or "unknown": r[1] for r in c("SELECT anonymity, COUNT(*) FROM proxies WHERE alive=1 GROUP BY anonymity")}
        https_ok = c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND https_ok=1").fetchone()[0]
        countries = [{"cc": r[0], "country": r[1], "n": r[2]} for r in
                     c("SELECT country_code, country, COUNT(*) n FROM proxies WHERE alive=1 AND country_code IS NOT NULL GROUP BY country_code ORDER BY n DESC LIMIT 15")]
        med = c("SELECT latency_ms FROM proxies WHERE alive=1 AND latency_ms IS NOT NULL ORDER BY latency_ms").fetchall()
        median = med[len(med) // 2][0] if med else None
        last_runs = [dict(r) for r in c("SELECT * FROM runs ORDER BY id DESC LIMIT 30")]
        edges = [0, 500, 1000, 1500, 2000, 3000, 4000, 6000, 8000, 100000]
        hist = []
        for lo, hi in zip(edges, edges[1:]):
            n_ = c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND latency_ms>=? AND latency_ms<?", (lo, hi)).fetchone()[0]
            hist.append({"lo": lo, "hi": hi, "n": n_})
        proto_https = {r[0]: r[1] for r in c("SELECT protocol, COUNT(*) FROM proxies WHERE alive=1 AND https_ok=1 GROUP BY protocol")}
        by_type = {"datacenter": c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND hosting=1 AND (mobile IS NULL OR mobile=0)").fetchone()[0],
                   "residential": c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND hosting=0 AND (mobile IS NULL OR mobile=0)").fetchone()[0],
                   "mobile": c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND mobile=1").fetchone()[0]}
        fast = c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND latency_ms<1000").fetchone()[0]
        with_auth = c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND username IS NOT NULL").fetchone()[0]
        unchecked = c("SELECT COUNT(*) FROM proxies WHERE last_checked IS NULL").fetchone()[0]
        reliable = c("SELECT COUNT(*) FROM proxies WHERE reliable=1").fetchone()[0]
        hist_rows = c("SELECT COUNT(*) FROM checks").fetchone()[0]
        quarantined = c("SELECT COUNT(*) FROM dead_cache").fetchone()[0]
        degraded = c("SELECT COUNT(*) FROM proxies WHERE alive=1 AND degraded=1").fetchone()[0]
        src_ok = c("SELECT COUNT(*) FROM source_stats WHERE last_error IS NULL").fetchone()[0]
        src_total = c("SELECT COUNT(*) FROM source_stats").fetchone()[0]
    return {"total": total, "alive": alive, "checked": checked, "by_protocol": by_proto, "by_anonymity": by_anon,
            "https_ok": https_ok, "countries": countries, "median_latency": median, "runs": last_runs,
            "sources_ok": src_ok, "sources_total": src_total, "latency_hist": hist, "proto_https": proto_https,
            "by_type": by_type, "fast": fast, "with_auth": with_auth, "unchecked": unchecked, "reliable": reliable,
            "history_rows": hist_rows, "quarantined": quarantined, "degraded": degraded}


def query_proxies(protocol=None, alive=None, anonymity=None, country=None, https_only=False, search=None,
                  sort="latency_ms", order="asc", page=1, per_page=100, max_latency=None, reliable_only=False):
    where, args = [], []
    if reliable_only:
        where.append("reliable=1")
    if protocol:
        where.append("protocol=?"); args.append(protocol)
    if alive is not None:
        where.append("alive=?"); args.append(int(alive))
        if not alive:
            where.append("last_checked IS NOT NULL")
    if anonymity:
        where.append("anonymity=?"); args.append(anonymity)
    if country:
        where.append("country_code=?"); args.append(country.upper())
    if https_only:
        where.append("https_ok=1")
    if max_latency:
        where.append("latency_ms<=?"); args.append(int(max_latency))
    if search:
        where.append("(ip LIKE ? OR sources LIKE ? OR isp LIKE ? OR country LIKE ?)")
        args += [f"%{search}%"] * 4
    sort = sort if sort in ("latency_ms", "last_checked", "score", "source_count", "ip", "port", "country", "protocol", "last_seen", "ok_count",
                            "uptime_24h", "alive_since", "gw_ok", "speed_kbps") else "latency_ms"
    order = "DESC" if order == "desc" else "ASC"
    nulls = " NULLS LAST" if sort in ("latency_ms", "uptime_24h", "alive_since", "speed_kbps") else ""
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    with _lock:
        total = CON.execute(f"SELECT COUNT(*) FROM proxies {wsql}", args).fetchone()[0]
        rows = CON.execute(f"SELECT * FROM proxies {wsql} ORDER BY {sort} {order}{nulls} LIMIT ? OFFSET ?",
                           args + [per_page, (page - 1) * per_page]).fetchall()
    return total, [dict(r) for r in rows]


def export_rows(protocol=None, alive_only=True, https_only=False, anonymity=None, max_latency=None, reliable_only=False):
    where, args = [], []
    if alive_only:
        where.append("alive=1")
    if reliable_only:
        where.append("reliable=1")
    if protocol:
        where.append("protocol=?"); args.append(protocol)
    if https_only:
        where.append("https_ok=1")
    if anonymity:
        where.append("anonymity=?"); args.append(anonymity)
    if max_latency:
        where.append("latency_ms<=?"); args.append(int(max_latency))
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    with _lock:
        return [dict(r) for r in CON.execute(f"SELECT * FROM proxies {wsql} ORDER BY latency_ms ASC NULLS LAST", args)]


def source_rows():
    with _lock:
        return [dict(r) for r in CON.execute("SELECT * FROM source_stats ORDER BY last_count DESC")]


def record_source_yield(rows):
    """rows: [(source_id, parsed, live)] after a full run; keeps the last 30 entries per source."""
    now = time.time()
    with _lock:
        CON.executemany("INSERT INTO source_yield (id, ts, parsed, live) VALUES (?,?,?,?)", [(i, now, p, l) for i, p, l in rows])
        CON.execute("""DELETE FROM source_yield WHERE rowid IN (
                         SELECT rowid FROM (SELECT rowid, row_number() OVER (PARTITION BY id ORDER BY ts DESC) rn FROM source_yield) WHERE rn > 30)""")
        CON.commit()


def source_yield_history(min_runs=5):
    """{source_id: [(parsed, live), ...] newest first} for sources with at least min_runs recorded runs."""
    out = {}
    with _lock:
        for sid, parsed, live in CON.execute("SELECT id, parsed, live FROM source_yield ORDER BY ts DESC"):
            out.setdefault(sid, []).append((parsed or 0, live or 0))
    return {k: v for k, v in out.items() if len(v) >= min_runs}


def clear_source_yield(ids):
    with _lock:
        CON.executemany("DELETE FROM source_yield WHERE id=?", [(i,) for i in ids])
        CON.commit()


def last_run_finished():
    with _lock:
        r = CON.execute("SELECT MAX(finished) FROM runs WHERE kind IN ('full','check') AND checked>0").fetchone()
    return r[0] if r and r[0] else None


def source_alive_contrib():
    """How many currently-alive proxies each source contributed."""
    counts = {}
    with _lock:
        for (srcs,) in CON.execute("SELECT sources FROM proxies WHERE alive=1"):
            for s in json.loads(srcs):
                counts[s] = counts.get(s, 0) + 1
    return counts


def clear_all():
    with _lock:
        CON.execute("DELETE FROM proxies")
        CON.execute("DELETE FROM runs")
        CON.commit()


def random_alive(protocol=None, country=None, https_only=False, anonymity=None, max_latency=None, n=1, reliable_only=False):
    where, args = ["alive=1"], []
    if reliable_only:
        where.append("reliable=1")
    if protocol:
        where.append("protocol=?"); args.append(protocol)
    if country:
        where.append("country_code=?"); args.append(country.upper())
    if https_only:
        where.append("https_ok=1")
    if anonymity:
        where.append("anonymity=?"); args.append(anonymity)
    if max_latency:
        where.append("latency_ms<=?"); args.append(int(max_latency))
    with _lock:
        rows = CON.execute(f"SELECT * FROM proxies WHERE {' AND '.join(where)} ORDER BY RANDOM() LIMIT ?", args + [int(n)]).fetchall()
    return [dict(r) for r in rows]


def add_custom(entries):
    """entries: [(ip, port, protocol, username, password)] -> insert if missing (source 'custom'); update credentials."""
    now = time.time()
    with _lock:
        for ip, port, proto, user, pw in entries:
            CON.execute("""INSERT OR IGNORE INTO proxies (ip, port, protocol, sources, source_count, score, first_seen, last_seen)
                           VALUES (?,?,?,?,1,1,?,?)""", (ip, port, proto, json.dumps(["custom"]), now, now))
            if user:
                CON.execute("UPDATE proxies SET username=?, password=? WHERE ip=? AND port=? AND protocol=?", (user, pw, ip, port, proto))
        CON.commit()


def add_private(entries, source_name):
    """entries: [(ip, port, protocol, username, password, country_code)] from an account provider."""
    now = time.time()
    with _lock:
        for ip, port, proto, user, pw, cc in entries:
            row = CON.execute("SELECT sources FROM proxies WHERE ip=? AND port=? AND protocol=?", (ip, port, proto)).fetchone()
            if row:
                srcs = sorted(set(json.loads(row[0])) | {source_name})
                CON.execute("""UPDATE proxies SET sources=?, source_count=?, score=score+5, last_seen=?, username=?, password=?,
                               country_code=COALESCE(country_code, ?) WHERE ip=? AND port=? AND protocol=?""",
                            (json.dumps(srcs), len(srcs), now, user, pw, cc, ip, port, proto))
            else:
                CON.execute("""INSERT INTO proxies (ip, port, protocol, sources, source_count, score, first_seen, last_seen,
                               username, password, country_code) VALUES (?,?,?,?,1,10,?,?,?,?,?)""",
                            (ip, port, proto, json.dumps([source_name]), now, now, user, pw, cc))
        CON.commit()
    return len(entries)


def save_speed(ip, port, protocol, kbps):
    with _lock:
        CON.execute("UPDATE proxies SET speed_kbps=?, speed_ts=? WHERE ip=? AND port=? AND protocol=?", (kbps, time.time(), ip, port, protocol))
        CON.commit()


def pool_for_gateway(cfg):
    return random_alive(cfg.get("protocol") or None, cfg.get("country") or None, bool(cfg.get("https_only")), None,
                        int(cfg.get("max_latency") or 0) or None, 800, bool(cfg.get("reliable_only")))


def get_proxy(ip, port, protocol):
    with _lock:
        r = CON.execute("SELECT * FROM proxies WHERE ip=? AND port=? AND protocol=?", (ip, port, protocol)).fetchone()
    return dict(r) if r else None
