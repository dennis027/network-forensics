"""Build investigations, evidence rows and telemetry directly, for precise rule tests."""

import datetime as dt
import itertools
import uuid

from apps.evidence.models import Evidence
from apps.investigations import services as inv_services
from apps.telemetry.models import Connection, DnsEvent, ExtractedFile, HttpEvent, SensorAlert, TlsEvent

T0 = dt.datetime(2026, 11, 20, 8, 0, tzinfo=dt.UTC)
_uid = itertools.count(1)


def uid() -> str:
    return f"C{next(_uid):012d}"


def make_case(user, title="Rule test"):
    return inv_services.create_investigation(actor=user, title=title)


def make_evidence(inv, user, name="test.pcap"):
    digest = uuid.uuid4().hex * 2
    return Evidence.objects.create(investigation=inv, display_name=name, file_format="pcap", size_bytes=100,
                                   md5=digest[:32], sha1=digest[:40], sha256=digest, uploaded_by=user,
                                   storage_path=f"test/{uuid.uuid4()}")


def at(seconds: float) -> dt.datetime:
    return T0 + dt.timedelta(seconds=seconds)


def conn(ev, src, dst, dport, t=0.0, *, proto="tcp", sport=40000, state="SF", out=100, inb=100, duration=1.0,
         service="", **extra):
    return Connection.objects.create(evidence=ev, investigation=ev.investigation, ts=at(t), uid=uid(), src_ip=src,
                                     src_port=sport, dst_ip=dst, dst_port=dport, proto=proto, service=service,
                                     duration=duration, orig_bytes=out, resp_bytes=inb, conn_state=state,
                                     orig_pkts=3, resp_pkts=3, **extra)


def dns(ev, src, query, t=0.0, *, qtype="A", rcode="NOERROR", answers=(), resolver="10.20.0.2"):
    return DnsEvent.objects.create(evidence=ev, investigation=ev.investigation, ts=at(t), uid=uid(), src_ip=src,
                                   src_port=5353, dst_ip=resolver, dst_port=53, proto="udp", query=query,
                                   qtype_name=qtype, rcode_name=rcode, answers=list(answers))


def http(ev, src, dst, t=0.0, *, uid_value=None, host="", uri="/", method="GET", ua="Mozilla/5.0", body=0):
    return HttpEvent.objects.create(evidence=ev, investigation=ev.investigation, ts=at(t), uid=uid_value or uid(),
                                    src_ip=src, src_port=40001, dst_ip=dst, dst_port=80, method=method, host=host,
                                    uri=uri, user_agent=ua, status_code=200, request_body_len=body)


def tls(ev, src, dst, t=0.0, **fields):
    defaults = {"server_name": "example.net", "subject": "CN=example.net", "issuer": "CN=Some CA",
                "cert_fingerprint": "ab" * 20, "self_signed": False, "san_dns": ["example.net"],
                "not_valid_before": T0 - dt.timedelta(days=30), "not_valid_after": T0 + dt.timedelta(days=300)}
    defaults.update(fields)
    return TlsEvent.objects.create(evidence=ev, investigation=ev.investigation, ts=at(t), uid=uid(), src_ip=src,
                                   src_port=40002, dst_ip=dst, dst_port=443, **defaults)


def exe(ev, client, server, t=0.0, *, uid_value="", sha256="e" * 64, mime="application/x-dosexec"):
    return ExtractedFile.objects.create(evidence=ev, investigation=ev.investigation, ts=at(t), fuid="Fabc",
                                        uid=uid_value, src_ip=client, dst_ip=server, source="HTTP", mime_type=mime,
                                        seen_bytes=40000, sha256=sha256, md5="d" * 32)


def alert(ev, src, dst, t=0.0, *, sid=9100003, severity=1, signature="TRACEHOUND test", techniques=("T1071.001",)):
    return SensorAlert.objects.create(evidence=ev, investigation=ev.investigation, ts=at(t), uid="", src_ip=src,
                                      src_port=40003, dst_ip=dst, dst_port=80, proto="tcp", signature_id=sid,
                                      signature=signature, category="A Network Trojan was detected",
                                      severity=severity, techniques=list(techniques))
