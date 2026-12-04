import json

import pytest

from apps.analysis import loaders


def test_mappers_reject_or_clean_hostile_values():
    assert loaders.map_conn({"id.orig_h": "not-an-ip", "id.resp_h": "10.0.0.1"}, {}) is None
    row = loaders.map_http({"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2", "id.orig_p": 99999,
                            "host": "evil\x00.example", "method": "G" * 100, "resp_mime_types": "not-a-list"}, {})
    assert row["host"] == "evil.example"
    assert len(row["method"]) == 16
    assert row["src_port"] is None
    assert row["resp_mime_types"] == []


def test_ts_accepts_iso_and_epoch():
    assert loaders._ts("2026-11-20T08:00:05.015000Z").year == 2026
    assert loaders._ts(1_700_000_000.5).year == 2023
    assert loaders._ts("garbage") is None


def test_self_signed_inference():
    assert loaders._self_signed("CN=a", "CN=a", "") is True
    assert loaders._self_signed("CN=a", "CN=CA", "ok") is False
    assert loaders._self_signed("", "", "self signed certificate in chain") is True
    assert loaders._self_signed("", "", "") is None


@pytest.mark.django_db
def test_bad_lines_are_counted_not_fatal(tmp_path, evidence):
    good = {"ts": "2026-11-20T08:00:05Z", "uid": "C1", "id.orig_h": "10.0.0.1", "id.orig_p": 1,
            "id.resp_h": "10.0.0.2", "id.resp_p": 80, "proto": "tcp"}
    (tmp_path / "conn.log").write_text("\n".join([
        json.dumps(good), "{not json", json.dumps({**good, "ts": None}), "[1,2]", json.dumps(good),
    ]))
    spec = loaders.LOGS[0]
    res = loaders.load_log(spec, tmp_path, evidence_id=evidence.pk, investigation_id=evidence.investigation_id,
                           ctx={"certs": {}, "extracted": {}})
    assert res.rows == 2 and res.skipped == 3
    assert res.errors and "invalid JSON" in res.errors[0]
