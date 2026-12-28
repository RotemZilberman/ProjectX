"""Dependency scheduling for trusted in-process training functions.

The graph is supplied by the application. Documents and model output are never
interpreted as job definitions. Workers never get a database connection.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from graphlib import TopologicalSorter
from time import monotonic
from typing import Callable

from . import store


@dataclass(frozen=True)
class Job:
    needs: tuple[str, ...]
    function: Callable
    parallel: bool = False
    retry: bool = False


def schedule(db, run, jobs, data, stop=None, workers=2):
    """Run dependency-ready jobs in bounded waves. Only the caller commits."""
    if not 1 <= workers <= 4 or (stop is not None and stop not in jobs):
        raise ValueError("Invalid schedule bounds")
    if any(set(job.needs) - jobs.keys() for job in jobs.values()):
        raise ValueError("Missing job dependency")
    graph = TopologicalSorter({name: j.needs for name, j in jobs.items()})
    graph.prepare()
    saved = {row["role"]: row["state"] for row in db.execute(
        "SELECT role,state FROM steps WHERE run=?", (run,))}
    if saved.keys() != jobs.keys() or data.keys() != {k for k, v in saved.items() if v == "done"}:
        raise ValueError("Incomplete checkpoint set")
    if any(set(jobs[name].needs) - data.keys() for name in data):
        raise ValueError("Checkpoint dependency is missing")

    def start(name):
        with db:
            db.execute("UPDATE steps SET attempts=attempts+1,state='running' WHERE run=? AND role=?",
                       (run, name))
            store.event(db, run, name, "running")
        return monotonic()

    def save(name, result, started):
        with db:
            db.execute("UPDATE steps SET state='done',result=?,sha256=? WHERE run=? AND role=?",
                       (store.encode(result), store.digest(result), run, name))
            store.event(db, run, name, "done", f"{monotonic()-started:.6f} s")
        data[name] = result

    def finish(name, started, function):
        try:
            result = function()
        except (TimeoutError, InterruptedError):
            if not jobs[name].retry:
                raise
            with db:
                store.event(db, run, name, "retry")
            started = start(name)
            result = jobs[name].function()
        save(name, result, started)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while graph.is_active():
            ready = graph.get_ready()
            pending = [n for n in ready if n not in data]
            # Commit successful siblings even when another independent check failed.
            batch = {n: (start(n), pool.submit(jobs[n].function))
                     for n in pending if jobs[n].parallel}
            failure = None
            for name, (started, future) in batch.items():
                try:
                    finish(name, started, future.result)
                except Exception as exc:
                    failure = failure or exc
            if failure:
                raise failure
            for name in pending:
                if name not in batch:
                    finish(name, start(name), jobs[name].function)
            graph.done(*ready)
            if stop in ready:
                with db:
                    db.execute("UPDATE runs SET state='paused' WHERE id=?", (run,))
                    store.event(db, run, stop, "paused")
                return False
    return True
