"""Probe/check worker process.

    python worker.py <stage> <input.jsonl> <output.jsonl> <concurrency> <timeout> [extra.json]

stage: tcp   - {"ip","port"}                       -> {"ip","port","open":bool}
       proto - {"ip","port","protocol",...}        -> {... , "ok":bool}
       check - candidate dicts; extra.json holds {"judges","own_ip","https_check"} -> full check result dicts

Runs on the selector event loop (never the Windows Proactor loop, which corrupted the heap under mass
cancellation in the long-running server) with at most ~200 concurrent sockets. The parent starts several
workers in parallel and tails the output files for progress. Each output line is flushed immediately.
"""
import asyncio
import json
import sys
import zlib

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import checker  # noqa: E402


async def main():
    stage, inp, outp, conc, timeout = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
    extra = json.load(open(sys.argv[6], encoding="utf-8")) if len(sys.argv) > 6 else {}
    items = [json.loads(l) for l in open(inp, encoding="utf-8") if l.strip()]
    conc = max(1, min(conc, 200))
    out = open(outp, "w", encoding="utf-8")
    queue = asyncio.Queue()
    for it in items:
        queue.put_nowait(it)

    def emit(obj):
        out.write(json.dumps(obj) + "\n")
        out.flush()

    async def worker():
        while True:
            try:
                it = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                if stage == "tcp":
                    ok = False
                    try:
                        _, w = await checker.connect_retry(it["ip"], it["port"], timeout)
                        ok = True
                        checker.abort_close(w)
                    except Exception:
                        pass
                    emit({"ip": it["ip"], "port": it["port"], "open": ok})
                elif stage == "proto":
                    ok = await checker.proto_probe(it["ip"], it["port"], it["protocol"], timeout)
                    emit({**it, "ok": ok})
                else:
                    r = await checker.check_one(it["ip"], it["port"], it["protocol"], extra["judges"], extra.get("own_ip"),
                                                timeout, extra.get("https_check", True),
                                                zlib.crc32(f'{it["ip"]}:{it["port"]}'.encode()) & 0xFFFF,   # stable across runs (hash() is per-process)
                                                it.get("username"), it.get("password"),
                                                retries=max(0, len(extra["judges"]) - 1))                  # every candidate gets every judge
                    emit(r)
            except Exception as e:  # noqa - never let one item kill the worker
                emit({"ip": it.get("ip"), "port": it.get("port"), "protocol": it.get("protocol"), "error": f"worker: {type(e).__name__}", "alive": False, "ok": False, "open": False})

    await asyncio.gather(*(worker() for _ in range(min(conc, max(1, len(items))))))
    out.close()


if __name__ == "__main__":
    asyncio.run(main())
