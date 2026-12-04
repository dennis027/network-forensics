import shutil
import struct
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "zeek"
EXE_FUID = "FfBwed1DINbSG4JVLd"


def make_pcap(payload: bytes = b"hello") -> bytes:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    return header + struct.pack("<IIII", 1_700_000_000, 0, len(payload), len(payload)) + payload


def upload(client, inv_id, data: bytes, filename="capture.pcap"):
    return client.post(f"/api/investigations/{inv_id}/evidence/?filename={filename}", data=data,
                       content_type="application/octet-stream")


@pytest.fixture
def case(client_for, analyst):
    return client_for(analyst).post("/api/investigations/", {"title": "Beaconing host"}, format="json").json()


@pytest.fixture
def evidence(case, client_for, analyst):
    from apps.evidence.models import Evidence

    res = upload(client_for(analyst), case["id"], make_pcap(b"q" * 200))
    assert res.status_code == 201, res.content
    return Evidence.objects.get(pk=res.json()["id"])


@pytest.fixture
def fake_tools(monkeypatch):
    """Stand in for the binaries: 'Zeek' writes the recorded lab logs and one extracted file."""
    from apps.analysis import tools

    calls = []

    def zeek(pcap, workdir):
        calls.append(("zeek", pcap))
        workdir.mkdir(parents=True, exist_ok=True)
        for log in FIXTURES.glob("*.log"):
            shutil.copy(log, workdir / log.name)
        (workdir / "extract_files").mkdir()
        (workdir / "extract_files" / EXE_FUID).write_bytes(b"MZ\x90\x00fake-pe")
        return tools.ToolResult("", "", 0)

    def suricata(pcap, outdir, home_nets):
        calls.append(("suricata", pcap))
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "eve.json").write_text(
            '{"timestamp":"2026-11-20T08:10:00.180400+0000","event_type":"alert","src_ip":"10.20.0.23",'
            '"src_port":53092,"dest_ip":"203.0.113.50","dest_port":80,"proto":"TCP","app_proto":"http",'
            '"alert":{"action":"allowed","signature_id":9100003,"rev":1,'
            '"signature":"TRACEHOUND HTTP POST to gate.php",'
            '"category":"A Network Trojan was detected","severity":1,'
            '"metadata":{"mitre_technique_id":["T1071.001"]}}}\n'
            '{"timestamp":"2026-11-20T08:10:01+0000","event_type":"stats"}\n')
        return tools.ToolResult("", "", 0)

    monkeypatch.setattr(tools, "zeek", zeek)
    monkeypatch.setattr(tools, "suricata", suricata)
    monkeypatch.setattr(tools, "capinfos", lambda pcap: {"packets": 1, "link_type": "raw"})
    monkeypatch.setattr(tools, "versions", lambda: {"zeek": "zeek version 9.0.2 (fake)"})
    return calls


def fixture_lines(name: str) -> int:
    return sum(1 for line in (FIXTURES / name).read_text().splitlines() if line.strip())
