import pytest

from apps.analysis.models import AnalysisJob, PacketView
from apps.audit.models import AuditEvent
from apps.detections.tests import factories as f

pytestmark = pytest.mark.django_db


@pytest.fixture
def ev(analyst):
    inv = f.make_case(analyst)
    e = f.make_evidence(inv, analyst)
    for i in range(10):
        f.conn(e, "10.20.0.23", "203.0.113.50", 80, t=i * 60, out=500, inb=50)
    f.conn(e, "10.20.0.15", "192.0.2.80", 80, t=30, out=100, inb=9000)
    for i, ua in enumerate(["Mozilla/5.0"] * 5 + ["WindowsPowerShell/5.1"]):
        f.http(e, "10.20.0.15", "192.0.2.80", t=i, host="www.example.com", ua=ua)
    f.alert(e, "10.20.0.23", "203.0.113.50")
    return e


def test_stack_common_and_rare(ev, client_for, analyst):
    c = client_for(analyst)
    base = f"/api/telemetry/stack/?investigation={ev.investigation_id}&dataset=http&field=user_agent"
    common = c.get(base).json()
    assert common["rows"][0] == {**common["rows"][0], "value": "Mozilla/5.0", "count": 5, "hosts": 1}
    rare = c.get(base + "&order=rare").json()
    assert rare["rows"][0]["value"] == "WindowsPowerShell/5.1" and rare["distinct"] == 2
    filtered = c.get(base + "&user_agent=powershell").json()
    assert filtered["records"] == 1
    assert c.get(f"/api/telemetry/stack/?investigation={ev.investigation_id}&dataset=http&field=password"
                 ).status_code == 400


def test_stack_requires_visible_scope(ev, client_for, other_analyst):
    res = client_for(other_analyst).get(
        f"/api/telemetry/stack/?investigation={ev.investigation_id}&dataset=connections&field=dst_port")
    assert res.status_code == 404


def test_graph_from_job_stats_and_live(ev, client_for, analyst):
    from apps.telemetry import graph

    c = client_for(analyst)
    live = c.get(f"/api/telemetry/graph/?evidence={ev.pk}").json()
    edge = next(e for e in live["edges"] if e["dst"] == "203.0.113.50")
    assert edge["connections"] == 10 and edge["bytes"] == 5500
    nodes = {n["id"]: n for n in live["nodes"]}
    assert nodes["10.20.0.23"]["internal"] and not nodes["203.0.113.50"]["internal"]
    AnalysisJob.objects.create(evidence=ev, pipeline_version="t", status="succeeded",
                               stats={"graph": graph.compute_edges(evidence_id=ev.pk)})
    inv_graph = c.get(f"/api/telemetry/graph/?investigation={ev.investigation_id}").json()
    assert {(e["src"], e["dst"]) for e in inv_graph["edges"]} == {(e["src"], e["dst"]) for e in live["edges"]}


def test_histogram(ev, client_for, analyst):
    res = client_for(analyst).get(f"/api/telemetry/histogram/?evidence={ev.pk}&buckets=20").json()
    assert res["bucket_seconds"] == 30
    assert sum(b["connections"] for b in res["buckets"]) == 11


def test_alerts_endpoint(ev, client_for, analyst):
    rows = client_for(analyst).get(f"/api/telemetry/alerts/?investigation={ev.investigation_id}&severity=1"
                                   ).json()["results"]
    assert rows[0]["signature_id"] == 9100003 and rows[0]["techniques"] == ["T1071.001"]


def test_packet_view_queued_cached_and_audited(ev, client_for, analyst, monkeypatch,
                                               django_capture_on_commit_callbacks):
    from apps.analysis import tools

    calls = []

    def fake_packets(pcap, flt, limit):
        calls.append(flt)
        return {"packets": [{"frame": 1}], "total": 1, "truncated": False}

    monkeypatch.setattr(tools, "tshark_packets", fake_packets)
    from apps.telemetry.models import Connection

    c0 = Connection.objects.filter(evidence=ev).order_by("ts").first()
    c = client_for(analyst)
    with django_capture_on_commit_callbacks(execute=True):
        res = c.post("/api/telemetry/packet-views/", {"evidence": str(ev.pk), "uid": c0.uid, "kind": "packets"},
                     format="json")
    assert res.status_code == 202, res.content
    pv = c.get(f"/api/telemetry/packet-views/{res.json()['id']}/").json()
    assert pv["status"] == "succeeded" and pv["result"]["packets"] == [{"frame": 1}]
    assert "ip.addr == 10.20.0.23" in calls[0] and "tcp.port == 80" in calls[0]
    again = c.post("/api/telemetry/packet-views/", {"evidence": str(ev.pk), "uid": c0.uid, "kind": "packets"},
                   format="json")
    assert again.status_code == 200 and len(calls) == 1
    assert AuditEvent.objects.filter(action="packets.viewed").count() == 2
    assert c.post("/api/telemetry/packet-views/", {"evidence": str(ev.pk), "uid": "nope", "kind": "stream"},
                  format="json").status_code == 404
    assert c.post("/api/telemetry/packet-views/", {"evidence": str(ev.pk), "uid": c0.uid, "kind": "frame"},
                  format="json").status_code == 400
    assert PacketView.objects.count() == 1


def test_packet_view_refused_on_integrity_failure(ev, client_for, analyst):
    from apps.telemetry.models import Connection

    ev.integrity_status = "mismatch"
    ev.save()
    uid = Connection.objects.filter(evidence=ev).first().uid
    res = client_for(analyst).post("/api/telemetry/packet-views/", {"evidence": str(ev.pk), "uid": uid,
                                                                     "kind": "packets"}, format="json")
    assert res.status_code == 400


def test_flow_filter_rejects_injection():
    from apps.analysis import tools

    with pytest.raises(ValueError):
        tools.flow_filter("tcp", "10.0.0.1 || 1", 1, "10.0.0.2", 2, 0, 1)
    assert tools.flow_filter("udp", "2001:db8::1", 53, "2001:db8::2", 5353, 0, 1).startswith("ipv6.addr")


def test_saved_hunts_ownership(client_for, analyst, other_analyst):
    c = client_for(analyst)
    res = c.post("/api/telemetry/hunts/", {"name": "PS downloads", "dataset": "http",
                                           "params": {"user_agent": "powershell", "investigation": "x"},
                                           "stack_field": "host", "shared": True}, format="json")
    assert res.status_code == 201, res.content
    assert res.json()["params"] == {"user_agent": "powershell"}
    hid = res.json()["id"]
    other = client_for(other_analyst)
    assert other.get("/api/telemetry/hunts/").json()["count"] == 1
    assert other.patch(f"/api/telemetry/hunts/{hid}/", {"name": "mine"}, format="json").status_code == 403
    assert other.delete(f"/api/telemetry/hunts/{hid}/").status_code == 403
    assert c.delete(f"/api/telemetry/hunts/{hid}/").status_code == 204


def test_hunt_library(client_for, analyst):
    lib = client_for(analyst).get("/api/telemetry/hunt-library/").json()
    assert len(lib["hunts"]) >= 10 and "user_agent" in lib["fields"]["http"]


def test_graph_keeps_flagged_pairs_and_names_hosts(analyst):
    from apps.detections.models import Detection
    from apps.telemetry import graph

    inv = f.make_case(analyst)
    e = f.make_evidence(inv, analyst)
    for i in range(30):  # a busy scan star that would otherwise fill the top-N
        for _ in range(3):
            f.conn(e, "10.20.0.66", f"10.20.1.{i}", 445)
    for i in range(20):
        f.conn(e, "10.20.0.30", "198.51.100.7", 443, t=i)
    f.conn(e, "10.20.0.23", "203.0.113.50", 443, out=900, inb=100)
    f.dns(e, "10.20.0.23", "c2.example.net.", answers=["203.0.113.50"])
    f.tls(e, "10.20.0.30", "198.51.100.7", server_name="updates.vendor.test")
    f.http(e, "10.20.0.30", "198.51.100.7", host="198.51.100.7")

    def det(rule, sev, src, dst):
        Detection.objects.create(investigation=inv, evidence=e, rule_id=rule, fingerprint=f"{rule}{src}{dst}",
                                 title=rule, severity=sev, confidence=80, explanation="x", src_ip=src, dst_ip=dst,
                                 first_seen=f.at(0), last_seen=f.at(1))

    det("beaconing", "high", "10.20.0.23", "203.0.113.50")
    det("port_scan", "medium", "10.20.0.66", None)
    out = graph.build([e], limit=10, investigation=inv)

    c2 = next(x for x in out["edges"] if x["dst"] == "203.0.113.50")
    assert c2["detections"] == {"count": 1, "max_severity": "high", "rules": ["beaconing"]}
    assert c2["bytes"] == 1000
    nodes = {n["id"]: n for n in out["nodes"]}
    assert nodes["203.0.113.50"]["name"] == "c2.example.net"
    assert nodes["10.20.0.66"]["rules"] == ["port_scan"] and nodes["10.20.0.66"]["max_severity"] == "medium"
    assert out["edges"][0]["dst"] == "203.0.113.50"  # flagged pairs lead
    assert out["truncated"] and out["total_edges"] == 32
    assert "beaconing" in out["rule_names"]

    wide = graph.build([e], limit=100, investigation=inv)
    names = {n["id"]: n["name"] for n in wide["nodes"]}
    assert names["198.51.100.7"] == "updates.vendor.test"  # TLS SNI beats an IP-literal Host header
    assert all(x["detections"] is None for x in wide["edges"] if x["dst"] != "203.0.113.50")

    Detection.objects.filter(rule_id="beaconing").update(status="false_positive")
    cleared = graph.build([e], limit=10, investigation=inv)
    assert all(x["detections"] is None for x in cleared["edges"])
