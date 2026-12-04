import pytest
from django.core.cache import cache
from rest_framework.test import APIClient

from apps.accounts.models import Role, User

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture(autouse=True)
def _isolated_cache(settings):
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    cache.clear()
    yield
    cache.clear()


@pytest.fixture(autouse=True)
def _evidence_root(settings, tmp_path):
    settings.EVIDENCE_ROOT = str(tmp_path / "evidence")
    settings.ARTIFACTS_ROOT = str(tmp_path / "artifacts")
    settings.ANALYSIS_AUTO_START = False
    return settings.EVIDENCE_ROOT


@pytest.fixture(autouse=True)
def _eager_celery():
    from config.celery import app

    app.conf.task_always_eager = True
    app.conf.task_eager_propagates = True
    yield


def make_user(username, role=Role.ANALYST, **extra):
    user = User(username=username, email=f"{username}@example.test", role=role, **extra)
    user.set_password(PASSWORD)
    user.save()
    return user


@pytest.fixture
def admin_user(db):
    return make_user("admin1", Role.ADMIN)


@pytest.fixture
def lead_user(db):
    return make_user("lead1", Role.LEAD)


@pytest.fixture
def analyst(db):
    return make_user("analyst1", Role.ANALYST)


@pytest.fixture
def other_analyst(db):
    return make_user("analyst2", Role.ANALYST)


@pytest.fixture
def viewer(db):
    return make_user("viewer1", Role.VIEWER)


@pytest.fixture
def client_for():
    def _client(user=None, *, csrf=False):
        client = APIClient(enforce_csrf_checks=csrf)
        if user is not None:
            client.force_authenticate(user=None)
            client.force_login(user)
        return client

    return _client
