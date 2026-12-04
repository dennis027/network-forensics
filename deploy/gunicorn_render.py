"""Gunicorn settings for the hosted (Render) container."""

import os

bind = f"0.0.0.0:{os.environ.get('PORT', '10000')}"
workers = 1  # task threads and the in-memory cache live in this one process
worker_class = "gthread"
threads = int(os.environ.get("WEB_THREADS", "8"))
timeout = 300  # a capture upload streams through one request
graceful_timeout = 20
accesslog = "-"
forwarded_allow_ips = "*"  # Render's proxy; client_ip() decides which hop to trust


def post_worker_init(worker):
    from config import inprocess

    if inprocess.enabled():
        inprocess.run_boot_tasks()
