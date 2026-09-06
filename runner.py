"""Run a probe/check stage across several worker processes and stream results back."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORKER = str(Path(__file__).parent / "worker.py")
MAX_PER_PROC = 200            # selector loop on Windows tolerates ~250 sockets per process


async def run_stage(stage, items, total_concurrency, timeout, extra=None, progress=None, on_results=None,
                    stop_event=None, max_procs=None):
    """
    items: list of dicts. Spawns N workers, each with <= 200 concurrent sockets, so that N*per_proc ~= total_concurrency.
    progress(done, total) is called about once a second; on_results(list_of_dicts) receives results as they arrive.
    Returns (done, list_of_all_results) - results are also delivered incrementally via on_results.
    """
    total = len(items)
    if not total:
        return 0, []
    n = max(1, min(max_procs or (os.cpu_count() or 4) * 2, -(-total_concurrency // MAX_PER_PROC), -(-total // 50)))
    per = max(1, min(MAX_PER_PROC, -(-total_concurrency // n)))
    tmp = Path(tempfile.mkdtemp(prefix="fpa_stage_"))
    extra_path = None
    if extra:
        extra_path = tmp / "extra.json"
        extra_path.write_text(json.dumps(extra), encoding="utf-8")
    procs, outs = [], []
    for i in range(n):
        chunk = items[i::n]
        if not chunk:
            continue
        inp, outp = tmp / f"in_{i}.jsonl", tmp / f"out_{i}.jsonl"
        with open(inp, "w", encoding="utf-8") as f:
            for it in chunk:
                f.write(json.dumps(it) + "\n")
        args = [sys.executable, "-X", "faulthandler", WORKER, stage, str(inp), str(outp), str(per), str(timeout)] + ([str(extra_path)] if extra_path else [])
        errp = tmp / f"err_{i}.log"
        # plain Popen: the Windows selector event loop has no asyncio subprocess support
        errf = open(errp, "w")
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=errf, cwd=str(Path(__file__).parent),
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        p.errp, p.errf = errp, errf
        procs.append(p)
        outs.append({"path": outp, "pos": 0, "fh": None, "buf": ""})
    done, results = 0, []

    def drain():
        nonlocal done
        new = []
        for o in outs:
            if o["fh"] is None:
                if not o["path"].exists():
                    continue
                o["fh"] = open(o["path"], "r", encoding="utf-8")
            data = o["fh"].read()
            if not data:
                continue
            o["buf"] += data
            lines = o["buf"].split("\n")
            o["buf"] = lines.pop()               # incomplete tail
            for ln in lines:
                if ln.strip():
                    try:
                        new.append(json.loads(ln))
                    except ValueError:
                        pass
        if new:
            done += len(new)
            results.extend(new)
            if on_results:
                on_results(new)
        return len(new)

    last = time.time()
    try:
        while any(p.poll() is None for p in procs):
            if stop_event and stop_event.is_set():
                for p in procs:
                    if p.poll() is None:
                        p.kill()
                break
            await asyncio.sleep(0.5)
            await asyncio.to_thread(drain)
            if progress and time.time() - last > 1:
                progress(done, total)
                last = time.time()
        await asyncio.sleep(0.2)
        drain()
        errors = []
        for p in procs:
            p.errf.close()
            if p.returncode not in (0, None):
                try:
                    err = p.errp.read_text(encoding="utf-8", errors="replace").strip().splitlines()
                    errors.append(f"worker exit {p.returncode}: {err[-1][:120] if err else ''}")
                except Exception:
                    errors.append(f"worker exit {p.returncode}")
        if progress:
            progress(done, total)
    finally:
        for o in outs:
            if o["fh"]:
                o["fh"].close()
        for f in tmp.glob("*"):
            try:
                f.unlink()
            except OSError:
                pass
        try:
            tmp.rmdir()
        except OSError:
            pass
    run_stage.last_errors = errors if 'errors' in locals() else []
    run_stage.last_procs = len(procs)
    return done, results
