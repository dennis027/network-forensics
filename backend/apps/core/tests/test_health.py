import pytest

pytestmark = pytest.mark.django_db


def test_health_reports_dependencies(client):
    res = client.get("/api/health/")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "checks": {"database": "ok", "cache": "ok"}}


def test_api_schema_requires_auth(client, analyst, client_for):
    assert client.get("/api/schema/").status_code == 403
    assert client_for(analyst).get("/api/schema/").status_code == 200


def test_error_envelope_shape(client):
    body = client.get("/api/investigations/").json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message", "details"}
