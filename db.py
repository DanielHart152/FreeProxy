"""SQLite storage for proxies, source stats and run history."""
import json
import sqlite3
import threading
import time
from pathlib import Path

DB_PATH = Path(__file__).parent / "proxies.db"
_lock = threading.Lock()


def connect():
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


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
    CREATE TABLE IF NOT EXISTS runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, started REAL, finished REAL,
        fetched INTEGER, new_proxies INTEGER, checked INTEGER, alive INTEGER, notes TEXT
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
                     ("speed_kbps", "INTEGER"), ("speed_ts", "REAL"), ("verified", "INTEGER")):
        if col not in cols:
            con.execute(f"ALTER TABLE proxies ADD COLUMN {col} {typ}")
    con.execute("UPDATE proxies SET check_count = ok_count + fail_count WHERE check_count = 0 AND last_checked IS NOT NULL")
    con.commit()
    return con


CON = init()


def upsert_candidates(merged, verified_names):
    """merged: {(ip,port,proto): {'sources': set, 'cc': str|None}} -> returns number of new rows."""
    now = time.time()
    new = 0
    with _lock:
        cur = CON.cursor()
        cur.execute("BEGIN")
        for (ip, port, proto), rec in merged.items():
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


def save_check_results(rows):
    """rows: list of dicts with ip, port, protocol, alive, latency_ms, exit_ip, anonymity, https_ok, error"""
    now = time.time()
    with _lock:
        CON.executemany("""UPDATE proxies SET last_checked=?, alive=?, latency_ms=?, exit_ip=?, anonymity=?, https_ok=?, error=?, judge=?, verified=?,
                           fail_count = CASE WHEN ? THEN 0 ELSE fail_count+1 END,
                           ok_count = ok_count + ?, check_count = check_count + 1
                           WHERE ip=? AND port=? AND protocol=?""",
                        [(now, int(r["alive"]), r.get("latency_ms"), r.get("exit_ip"), r.get("anonymity"), r.get("https_ok"),
                          r.get("error"), r.get("judge"), r.get("verified"), int(r["alive"]), int(r["alive"]), r["ip"], r["port"], r["protocol"]) for r in rows])
        CON.commit()


def prune_dead(max_fail=3):
    with _lock:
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
        src_ok = c("SELECT COUNT(*) FROM source_stats WHERE last_error IS NULL").fetchone()[0]
        src_total = c("SELECT COUNT(*) FROM source_stats").fetchone()[0]
    return {"total": total, "alive": alive, "checked": checked, "by_protocol": by_proto, "by_anonymity": by_anon,
            "https_ok": https_ok, "countries": countries, "median_latency": median, "runs": last_runs,
            "sources_ok": src_ok, "sources_total": src_total, "latency_hist": hist, "proto_https": proto_https,
            "by_type": by_type, "fast": fast, "with_auth": with_auth, "unchecked": unchecked}


def query_proxies(protocol=None, alive=None, anonymity=None, country=None, https_only=False, search=None,
                  sort="latency_ms", order="asc", page=1, per_page=100, max_latency=None):
    where, args = [], []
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
    sort = sort if sort in ("latency_ms", "last_checked", "score", "source_count", "ip", "port", "country", "protocol", "last_seen", "ok_count") else "latency_ms"
    order = "DESC" if order == "desc" else "ASC"
    nulls = " NULLS LAST" if sort == "latency_ms" else ""
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    with _lock:
        total = CON.execute(f"SELECT COUNT(*) FROM proxies {wsql}", args).fetchone()[0]
        rows = CON.execute(f"SELECT * FROM proxies {wsql} ORDER BY {sort} {order}{nulls} LIMIT ? OFFSET ?",
                           args + [per_page, (page - 1) * per_page]).fetchall()
    return total, [dict(r) for r in rows]


def export_rows(protocol=None, alive_only=True, https_only=False, anonymity=None, max_latency=None):
    where, args = [], []
    if alive_only:
        where.append("alive=1")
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


def random_alive(protocol=None, country=None, https_only=False, anonymity=None, max_latency=None, n=1):
    where, args = ["alive=1"], []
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
                        int(cfg.get("max_latency") or 0) or None, 500)


def get_proxy(ip, port, protocol):
    with _lock:
        r = CON.execute("SELECT * FROM proxies WHERE ip=? AND port=? AND protocol=?", (ip, port, protocol)).fetchone()
    return dict(r) if r else None
