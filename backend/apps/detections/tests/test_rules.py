"""Each behavioural rule against hand-built telemetry: fires on the pattern, stays quiet on look-alikes."""

import random

import pytest

from apps.detections import engine
from apps.detections.models import Detection

from . import factories as f

pytestmark = pytest.mark.django_db

INTERNAL, C2, OTHER = "10.20.0.23", "203.0.113.50", "203.0.113.99"


@pytest.fixture
def ev(analyst):
    return f.make_evidence(f.make_case(analyst), analyst)


def run(ev, rule):
    engine.run_for_evidence(ev, only=[rule])
    return list(Detection.objects.filter(evidence=ev, rule_id=rule))


def test_port_scan_fires_on_rejected_probes(ev):
    for port in range(1, 151):
        f.conn(ev, "10.20.0.66", "10.20.0.10", port, t=port * 0.05, state="REJ" if port not in (22, 80) else "RSTO")
    (det,) = run(ev, "port_scan")
    assert det.src_ip == "10.20.0.66" and det.dst_ip == "10.20.0.10"
    assert det.metrics["pairs"] == 150 and det.metrics["failed"] == 148
    assert "150 distinct host:port pairs" in det.explanation
    assert set(det.entities["answered"]) == {"10.20.0.10:22", "10.20.0.10:80"}
    assert det.techniques == ["T1046"]


def test_port_scan_ignores_busy_but_successful_client(ev):
    for port in range(1, 151):  # e.g. a monitoring system: many ports, all answered
        f.conn(ev, "10.20.0.7", "10.20.0.10", port, t=port, state="SF")
    assert run(ev, "port_scan") == []


def test_beaconing_detects_regular_interval_and_reports_domain(ev):
    rng = random.Random(1)  # noqa: S311 - test data
    t = 0.0
    for _ in range(30):
        f.conn(ev, INTERNAL, C2, 80, t=t, out=500, inb=40)
        t += 60 * (1 + rng.uniform(-0.02, 0.02))
    f.dns(ev, INTERNAL, "cdn-update-check.example.net", answers=[C2])
    (det,) = run(ev, "beaconing")
    assert det.metrics["connections"] == 30
    assert 59 < det.metrics["interval_s"] < 61 and det.metrics["cv"] < 0.05
    assert det.confidence >= 90 and det.severity == "high"
    assert det.entities["domain"] == "cdn-update-check.example.net"


def test_beaconing_ignores_irregular_traffic_and_internal_destinations(ev):
    rng = random.Random(2)  # noqa: S311 - test data
    t = 0.0
    for _ in range(30):
        f.conn(ev, INTERNAL, OTHER, 443, t=t)
        t += rng.uniform(5, 600)  # human browsing
    t = 0.0
    for _ in range(30):
        f.conn(ev, INTERNAL, "10.20.0.2", 53, t=t, proto="udp")  # perfectly regular, but internal
        t += 60
    assert run(ev, "beaconing") == []


def test_dns_tunnel_detects_encoded_subdomains(ev):
    rng = random.Random(3)  # noqa: S311 - test data
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(60):
        label = "".join(rng.choice(alphabet) for _ in range(40))
        f.dns(ev, "10.20.0.31", f"{label}.{i:04d}.t.exfil-tunnel.example", t=i, qtype="TXT")
    for i in range(60):  # many unique but short, readable names under one CDN domain: not a tunnel
        f.dns(ev, "10.20.0.31", f"img{i}.static.cdn.example", t=i)
    (det,) = run(ev, "dns_tunnel")
    assert det.entities["domain"] == "exfil-tunnel.example"
    assert det.metrics["unique_subdomains"] == 60 and det.metrics["txt_null_ratio"] == 1.0
    assert det.confidence >= 85


def test_dga_detects_random_nxdomains_and_resolution(ev):
    rng = random.Random(4)  # noqa: S311 - test data
    chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(40):
        name = "".join(rng.choice(chars) for _ in range(15))
        f.dns(ev, "10.20.0.44", f"{name}.test", t=i, rcode="NXDOMAIN")
    f.dns(ev, "10.20.0.44", "qz7xk2vmp9rt4w.test", t=50, answers=[C2])
    f.conn(ev, "10.20.0.44", C2, 443, t=55)
    (det,) = run(ev, "dga")
    assert det.metrics["nxdomain"] == 40 and det.metrics["resolved"] == 1
    assert det.entities["contacted"] == ["qz7xk2vmp9rt4w.test"]
    assert det.severity == "high"


def test_dga_ignores_readable_typos(ev):
    for i in range(40):
        f.dns(ev, "10.20.0.45", f"intranet{i}.corp.example", t=i, rcode="NXDOMAIN")
    assert run(ev, "dga") == []


def test_exfiltration_large_outbound_with_http_upload(ev):
    c = f.conn(ev, "10.20.0.52", "198.51.100.77", 8080, out=12 * 1024 * 1024, inb=300)
    f.http(ev, "10.20.0.52", "198.51.100.77", uid_value=c.uid, method="POST", host="198.51.100.77",
           uri="/upload/q4-finance.tar.gz", ua="curl/8.5.0", body=12 * 1024 * 1024)
    f.conn(ev, "10.20.0.53", "198.51.100.78", 443, out=20 * 1024 * 1024, inb=20 * 1024 * 1024)  # balanced: sync
    (det,) = run(ev, "data_exfiltration")
    assert det.src_ip == "10.20.0.52" and det.metrics["bytes_out"] == 12 * 1024 * 1024
    assert "T1048.003" in det.techniques
    assert det.entities["http_upload"]["uri"] == "/upload/q4-finance.tar.gz"


def test_long_connection_ssh(ev):
    f.conn(ev, INTERNAL, "192.0.2.10", 22, duration=9000, service="ssh")
    f.conn(ev, INTERNAL, "10.20.0.10", 22, duration=9000, service="ssh")  # internal: not evaluated by default
    (det,) = run(ev, "long_connection")
    assert det.dst_ip == "192.0.2.10" and "T1021.004" in det.techniques
    assert det.metrics["longest_s"] == 9000


def test_brute_force_window_and_possible_success(ev):
    for i in range(40):
        f.conn(ev, "10.20.0.99", "10.20.0.10", 22, t=i * 3, out=1500, inb=1800)
    f.conn(ev, "10.20.0.99", "10.20.0.10", 22, t=200, out=90000, inb=400000)  # a session that got in?
    for i in range(40):  # same count but spread over hours: not brute force
        f.conn(ev, "10.20.0.98", "10.20.0.10", 22, t=i * 900)
    (det,) = run(ev, "brute_force")
    assert det.src_ip == "10.20.0.99" and det.metrics["max_in_window"] == 41
    assert det.severity == "critical" and len(det.entities["possible_success"]) == 1


def test_suspicious_tls_self_signed_expired_and_mismatched(ev):
    import datetime as dt

    for i in range(3):
        f.tls(ev, INTERNAL, C2, t=i, server_name="cdn-update-check.example.net", subject="CN=localhost",
              issuer="CN=localhost", self_signed=True, san_dns=[], cert_fingerprint="cd" * 20,
              not_valid_after=f.T0 - dt.timedelta(days=35))
    f.tls(ev, INTERNAL, "192.0.2.44", server_name="portal.example.org", subject="CN=portal.example.org",
          issuer="CN=Example Lab Issuing CA 1", san_dns=["portal.example.org"])  # private CA but valid: fine
    (det,) = run(ev, "suspicious_tls")
    assert det.event_count == 3 and det.severity == "high"
    assert any("expired 35 days" in r for r in det.entities["reasons"])
    assert any("localhost" in r for r in det.entities["reasons"])


def test_executable_download_by_powershell(ev):
    h = f.http(ev, "10.20.0.15", "198.51.100.23", host="198.51.100.23", uri="/dl/invoice_2026-11.exe",
               ua="Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1")
    f.exe(ev, "10.20.0.15", "198.51.100.23", uid_value=h.uid)
    f.exe(ev, "10.20.0.15", "10.20.0.5", sha256="f" * 64)  # from an internal update server: ignored
    (det,) = run(ev, "executable_download")
    assert det.severity == "high" and "T1059.001" in det.techniques
    assert det.entities["sha256"] == "e" * 64
    assert "scripting tool" in det.explanation and "bare IP" in det.explanation


def test_suricata_alerts_grouped_by_signature_and_pair(ev):
    for i in range(5):
        f.alert(ev, INTERNAL, C2, t=i)
    f.alert(ev, INTERNAL, C2, sid=9100099, severity=3, signature="TRACEHOUND low", techniques=())
    dets = run(ev, "suricata")
    by_sid = {d.entities["signature_id"]: d for d in dets}
    assert by_sid[9100003].event_count == 5 and by_sid[9100003].severity == "high"
    assert by_sid[9100003].techniques == ["T1071.001"] and by_sid[9100003].source == "suricata"
    assert by_sid[9100099].severity == "low"
