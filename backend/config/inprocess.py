"""Run Celery tasks inside the API process (TRACEHOUND_INPROCESS_TASKS=true).

For single-container hosting with no Redis (Render's free web service). ``apply_async``
hands the task to a background thread instead of a broker, so the request returns at once
and the UI follows progress by polling the job row, as it does with real workers.

Two lanes, each one thread, so memory use stays predictable on a small instance:
  - "analysis": parsing and detections (Zeek, Suricata, large aggregations), one at a time;
  - "interactive": packet views, enrichment, retro-hunts, integrity checks, so a quick
    request is not stuck behind a long capture.

What this gives up compared with Docker Compose is the separate, network-less, read-only
analysis sandbox: see "Security trade-offs" in docs/deploy-render.md.
"""

from __future__ import annotations

import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger("tracehound.inprocess")

HEAVY_TASKS = {"analysis.run", "detections.run"}
_pools: dict[str, ThreadPoolExecutor] = {}
_lock = threading.Lock()


def enabled() -> bool:
    return os.environ.get("TRACEHOUND_INPROCESS_TASKS", "").lower() in ("1", "true", "yes", "on")


def lane(task_name: str) -> str:
    return "analysis" if task_name in HEAVY_TASKS else "interactive"


def _pool(name: str) -> ThreadPoolExecutor:
    # Created on first use, i.e. in the serving process: never inherited across a fork.
    with _lock:
        if name not in _pools:
            _pools[name] = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"task-{name}")
        return _pools[name]


def _run(task, args, kwargs) -> None:
    from django.db import close_old_connections, connections

    close_old_connections()
    try:
        result = task.apply(args=args, kwargs=kwargs, throw=False)
        if result.failed():
            log.error("task %s failed: %r", task.name, result.result)
    except Exception:
        log.exception("task %s crashed", task.name)
    finally:
        connections.close_all()


def submit(task, args=None, kwargs=None):
    return _pool(lane(task.name)).submit(_run, task, tuple(args or ()), dict(kwargs or {}))


def install() -> None:
    """Route every task's apply_async (and so .delay) to a background thread."""
    from celery.app.task import Task

    def apply_async(self, args=None, kwargs=None, **options):
        submit(self, args, kwargs)

    Task.apply_async = apply_async
    log.info("Celery tasks run in-process on background threads")


def run_boot_tasks() -> None:
    """Run ``manage.py hosted_boot`` once, on a thread of the serving process.

    On a thread so the port opens at once (Render's health check), and in this process so
    any analysis it queues runs on this process's task threads.
    """
    def boot():
        from django.core.management import call_command
        from django.db import connections

        try:
            call_command("hosted_boot")
        except Exception:
            log.exception("hosted_boot failed")
        finally:
            connections.close_all()

    threading.Thread(target=boot, name="hosted-boot", daemon=True).start()
