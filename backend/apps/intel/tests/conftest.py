import pytest


@pytest.fixture(autouse=True)
def _run_on_commit(monkeypatch):
    """Retro-hunts are queued on commit; tests run inside one transaction, so run them at once."""
    from django.db import transaction

    monkeypatch.setattr(transaction, "on_commit", lambda fn, using=None, robust=False: fn())
