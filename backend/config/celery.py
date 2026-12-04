import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

app = Celery("tracehound")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()

from . import inprocess  # noqa: E402

if inprocess.enabled():
    inprocess.install()
