from celery import shared_task


@shared_task(name="core.ping")
def ping() -> str:
    """Round-trip check that a worker is consuming the default queue."""
    return "pong"
