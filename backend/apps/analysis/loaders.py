"""Zeek JSON logs → normalised telemetry tables, loaded with PostgreSQL COPY.

Log content is derived from attacker-controlled packets, so every value is treated as
untrusted: strings are stripped of NUL bytes (PostgreSQL text cannot hold them) and cut to
the column width, numbers are coerced, and a malformed line is counted and skipped rather
than aborting the whole load.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from django.db import connection

from apps.telemetry.models import (
    Connection,
    DnsEvent,
    ExtractedFile,
    HttpEvent,
    SensorAlert,
    TlsEvent,
    ZeekNotice,
)

logger = logging.getLogger(__name__)


# --- value coercion -------------------------------------------------------------------------

def _text(value, limit: int | None = None) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    value = value.replace("\x00", "")
    return value[:limit] if limit else value


def _int(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _port(value):
    n = _int(value)
    return n if n is not None and 0 <= n <= 65535 else None


def _float(value):
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _bool(value):
    return value if isinstance(value, bool) else None


def _ip(value):
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _ts(value):
    """Zeek writes ISO-8601 with our policy; plain epoch floats are accepted too."""
    if value is None:
        return None
    if isinstance(value, int | float):
        return dt.datetime.fromtimestamp(value, dt.UTC)
    try:
        parsed = dt.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)


def _list(value, limit: int, max_items: int = 50) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_text(v, limit) for v in value[:max_items] if v is not None]


def _floats(value, max_items: int = 50) -> list[float]:
    if not isinstance(value, list):
        return []
    return [f for f in (_float(v) for v in value[:max_items]) if f is not None]


# --- log reading ----------------------------------------------------------------------------

@dataclass
class LoadResult:
    rows: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)


def read_json_log(path: Path, result: LoadResult) -> Iterator[dict]:
    if not path.exists():
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                result.skipped += 1
                if len(result.errors) < 5:
                    result.errors.append(f"{path.name}:{lineno}: invalid JSON")
                continue
            if isinstance(record, dict):
                yield record
            else:
                result.skipped += 1


def _flow(rec: dict) -> dict | None:
    src, dst = _ip(rec.get("id.orig_h")), _ip(rec.get("id.resp_h"))
    if not src or not dst:
        return None
    return {
        "uid": _text(rec.get("uid"), 32),
        "src_ip": src,
        "src_port": _port(rec.get("id.orig_p")),
        "dst_ip": dst,
        "dst_port": _port(rec.get("id.resp_p")),
    }


# --- per-log mappers: Zeek record → dict of column values (or None to skip) ------------------

def map_conn(rec: dict, ctx: dict) -> dict | None:
    flow = _flow(rec)
    if flow is None:
        return None
    return {
        **flow,
        "proto": _text(rec.get("proto"), 8),
        "service": _text(rec.get("service"), 64),
        "duration": _float(rec.get("duration")),
        "orig_bytes": _int(rec.get("orig_bytes")),
        "resp_bytes": _int(rec.get("resp_bytes")),
        "conn_state": _text(rec.get("conn_state"), 8),
        "history": _text(rec.get("history"), 64),
        "missed_bytes": _int(rec.get("missed_bytes")) or 0,
        "orig_pkts": _int(rec.get("orig_pkts")),
        "resp_pkts": _int(rec.get("resp_pkts")),
        "orig_ip_bytes": _int(rec.get("orig_ip_bytes")),
        "resp_ip_bytes": _int(rec.get("resp_ip_bytes")),
        "local_orig": _bool(rec.get("local_orig")),
        "local_resp": _bool(rec.get("local_resp")),
    }


def map_dns(rec: dict, ctx: dict) -> dict | None:
    flow = _flow(rec)
    if flow is None:
        return None
    return {
        **flow,
        "proto": _text(rec.get("proto"), 8),
        "trans_id": _int(rec.get("trans_id")),
        "query": _text(rec.get("query"), 512),
        "qtype_name": _text(rec.get("qtype_name"), 16),
        "rcode_name": _text(rec.get("rcode_name"), 16),
        "answers": _list(rec.get("answers"), 512),
        "ttls": _floats(rec.get("TTLs")),
        "rtt": _float(rec.get("rtt")),
        "rejected": bool(rec.get("rejected")),
    }


def map_http(rec: dict, ctx: dict) -> dict | None:
    flow = _flow(rec)
    if flow is None:
        return None
    return {
        **flow,
        "trans_depth": _int(rec.get("trans_depth")),
        "method": _text(rec.get("method"), 16),
        "host": _text(rec.get("host"), 512),
        "uri": _text(rec.get("uri"), 8192),
        "referrer": _text(rec.get("referrer"), 8192),
        "user_agent": _text(rec.get("user_agent"), 2048),
        "status_code": _int(rec.get("status_code")),
        "status_msg": _text(rec.get("status_msg"), 128),
        "request_body_len": _int(rec.get("request_body_len")),
        "response_body_len": _int(rec.get("response_body_len")),
        "orig_mime_types": _list(rec.get("orig_mime_types"), 128),
        "resp_mime_types": _list(rec.get("resp_mime_types"), 128),
        "orig_fuids": _list(rec.get("orig_fuids"), 32),
        "resp_fuids": _list(rec.get("resp_fuids"), 32),
    }


def map_ssl(rec: dict, ctx: dict) -> dict | None:
    flow = _flow(rec)
    if flow is None:
        return None
    chain = rec.get("cert_chain_fps") or []
    leaf_fp = _text(chain[0], 64) if isinstance(chain, list) and chain else ""
    cert = ctx["certs"].get(leaf_fp, {})
    subject = _text(cert.get("certificate.subject") or rec.get("subject"), 4096)
    issuer = _text(cert.get("certificate.issuer") or rec.get("issuer"), 4096)
    return {
        **flow,
        "version": _text(rec.get("version"), 32),
        "cipher": _text(rec.get("cipher"), 128),
        "server_name": _text(rec.get("server_name"), 512),
        "established": _bool(rec.get("established")),
        "resumed": _bool(rec.get("resumed")),
        "validation_status": _text(rec.get("validation_status"), 255),
        "cert_fingerprint": leaf_fp,
        "subject": subject,
        "issuer": issuer,
        "not_valid_before": _ts(cert.get("certificate.not_valid_before")),
        "not_valid_after": _ts(cert.get("certificate.not_valid_after")),
        "san_dns": _list(cert.get("san.dns"), 512),
        "self_signed": _self_signed(subject, issuer, rec.get("validation_status") or ""),
    }


def _self_signed(subject: str, issuer: str, validation_status: str) -> bool | None:
    """Same subject and issuer is the classic self-signed signature; Zeek's validation says so too."""
    if not subject and not validation_status:
        return None
    return (bool(subject) and subject == issuer) or "self signed" in validation_status


def map_files(rec: dict, ctx: dict) -> dict | None:
    fuid = _text(rec.get("fuid"), 32)
    if not fuid:
        return None
    extracted = ctx["extracted"].get(fuid)
    return {
        "fuid": fuid,
        "uid": _text(rec.get("uid"), 32),
        "src_ip": _ip(rec.get("id.orig_h")),
        "dst_ip": _ip(rec.get("id.resp_h")),
        "source": _text(rec.get("source"), 32),
        "analyzers": _list(rec.get("analyzers"), 32),
        "mime_type": _text(rec.get("mime_type"), 128),
        "filename": _text(rec.get("filename"), 512),
        "duration": _float(rec.get("duration")),
        "seen_bytes": _int(rec.get("seen_bytes")),
        "total_bytes": _int(rec.get("total_bytes")),
        "missing_bytes": _int(rec.get("missing_bytes")),
        "md5": _text(rec.get("md5"), 32),
        "sha1": _text(rec.get("sha1"), 40),
        "sha256": _text(rec.get("sha256"), 64),
        "extracted_path": extracted[0] if extracted else "",
        "extracted_size": extracted[1] if extracted else None,
    }


def map_notice(rec: dict, ctx: dict) -> dict | None:
    return {
        "kind": "notice",
        "uid": _text(rec.get("uid"), 32),
        "src_ip": _ip(rec.get("id.orig_h") or rec.get("src")),
        "src_port": _port(rec.get("id.orig_p")),
        "dst_ip": _ip(rec.get("id.resp_h") or rec.get("dst")),
        "dst_port": _port(rec.get("id.resp_p") or rec.get("p")),
        "name": _text(rec.get("note"), 128) or "unknown",
        "message": _text(rec.get("msg"), 4096),
        "sub": _text(rec.get("sub"), 4096),
    }


def map_weird(rec: dict, ctx: dict) -> dict | None:
    return {
        "kind": "weird",
        "uid": _text(rec.get("uid"), 32),
        "src_ip": _ip(rec.get("id.orig_h")),
        "src_port": _port(rec.get("id.orig_p")),
        "dst_ip": _ip(rec.get("id.resp_h")),
        "dst_port": _port(rec.get("id.resp_p")),
        "name": _text(rec.get("name"), 128) or "unknown",
        "message": _text(rec.get("addl"), 4096),
        "sub": _text(rec.get("source"), 4096),
    }


@dataclass(frozen=True)
class LogSpec:
    filename: str
    model: type
    mapper: Callable[[dict, dict], dict | None]


LOGS = (
    LogSpec("conn.log", Connection, map_conn),
    LogSpec("dns.log", DnsEvent, map_dns),
    LogSpec("http.log", HttpEvent, map_http),
    LogSpec("ssl.log", TlsEvent, map_ssl),
    LogSpec("files.log", ExtractedFile, map_files),
    LogSpec("notice.log", ZeekNotice, map_notice),
    LogSpec("weird.log", ZeekNotice, map_weird),
)


def load_certificates(log_dir: Path) -> dict[str, dict]:
    certs: dict[str, dict] = {}
    for rec in read_json_log(log_dir / "x509.log", LoadResult()):
        fp = rec.get("fingerprint")
        if isinstance(fp, str):
            certs[fp] = rec
    return certs


# --- COPY ------------------------------------------------------------------------------------

def _fields(model):
    return [f for f in model._meta.concrete_fields if not f.primary_key]


def copy_rows(model, rows: Iterable[dict]) -> int:
    """Stream rows into ``model``'s table with COPY. Every row must have every column."""
    fields = _fields(model)
    columns = [f.column for f in fields]
    attnames = [f.attname for f in fields]
    table = connection.ops.quote_name(model._meta.db_table)
    col_sql = ", ".join(connection.ops.quote_name(c) for c in columns)
    count = 0
    with connection.cursor() as cur:
        with cur.cursor.copy(f"COPY {table} ({col_sql}) FROM STDIN") as copy:  # noqa: S608 - names from model meta
            for row in rows:
                copy.write_row([row.get(a) for a in attnames])
                count += 1
    return count


def load_log(spec: LogSpec, log_dir: Path, *, evidence_id, investigation_id, ctx: dict) -> LoadResult:
    result = LoadResult()

    def rows():
        for rec in read_json_log(log_dir / spec.filename, result):
            try:
                mapped = spec.mapper(rec, ctx)
            except Exception as exc:  # noqa: BLE001 - one bad record must not abort the load
                mapped = None
                if len(result.errors) < 5:
                    result.errors.append(f"{spec.filename}: {type(exc).__name__}")
            if mapped is None:
                result.skipped += 1
                continue
            ts = _ts(rec.get("ts"))
            if ts is None:
                result.skipped += 1
                continue
            mapped.update(ts=ts, evidence_id=evidence_id, investigation_id=investigation_id)
            yield mapped

    result.rows = copy_rows(spec.model, rows())
    return result


def load_all(log_dir: Path, *, evidence_id, investigation_id, extracted: dict[str, tuple[str, int]]) -> dict:
    """Load every supported log. Caller owns the transaction. Returns per-log counts."""
    ctx = {"certs": load_certificates(log_dir), "extracted": extracted}
    summary = {}
    for spec in LOGS:
        res = load_log(spec, log_dir, evidence_id=evidence_id, investigation_id=investigation_id, ctx=ctx)
        summary[spec.filename] = {"rows": res.rows, "skipped": res.skipped, "errors": res.errors}
        logger.info("loaded %s: %d rows (%d skipped)", spec.filename, res.rows, res.skipped)
    return summary


def delete_for_evidence(evidence_id) -> None:
    for model in {spec.model for spec in LOGS} | {SensorAlert}:
        model.objects.filter(evidence_id=evidence_id).delete()


# --- Suricata EVE ----------------------------------------------------------------------------

def map_eve_alert(rec: dict) -> dict | None:
    alert = rec.get("alert")
    src, dst = _ip(rec.get("src_ip")), _ip(rec.get("dest_ip"))
    if not isinstance(alert, dict) or not src or not dst:
        return None
    sid = _int(alert.get("signature_id"))
    if sid is None:
        return None
    meta = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
    techniques = [t for t in _list(meta.get("mitre_technique_id"), 16, 10) if t.startswith("T")]
    return {
        "uid": "",
        "src_ip": src,
        "src_port": _port(rec.get("src_port")),
        "dst_ip": dst,
        "dst_port": _port(rec.get("dest_port")),
        "proto": _text(rec.get("proto"), 16).lower(),
        "app_proto": _text(rec.get("app_proto"), 32),
        "signature_id": sid,
        "rev": _int(alert.get("rev")),
        "signature": _text(alert.get("signature"), 512),
        "category": _text(alert.get("category"), 255),
        "severity": max(1, min(_int(alert.get("severity")) or 3, 4)),
        "action": _text(alert.get("action"), 16),
        "flow_id": _int(rec.get("flow_id")),
        "techniques": techniques,
    }


def load_suricata(eve_path: Path, *, evidence_id, investigation_id) -> dict:
    """Load alert events from eve.json (other event types are ignored, not counted as skipped)."""
    result = LoadResult()

    def rows():
        for rec in read_json_log(eve_path, result):
            if rec.get("event_type") != "alert":
                continue
            mapped = map_eve_alert(rec)
            ts = _ts(rec.get("timestamp"))
            if mapped is None or ts is None:
                result.skipped += 1
                continue
            mapped.update(ts=ts, evidence_id=evidence_id, investigation_id=investigation_id)
            yield mapped

    result.rows = copy_rows(SensorAlert, rows())
    linked = link_alerts_to_connections(evidence_id) if result.rows else 0
    return {"rows": result.rows, "skipped": result.skipped, "errors": result.errors, "linked": linked}


def link_alerts_to_connections(evidence_id) -> int:
    """Give each alert the Zeek uid of the connection with the same 5-tuple that spans its time."""
    alert, conn = SensorAlert._meta.db_table, Connection._meta.db_table
    sql = f"""
        UPDATE {alert} a SET uid = c.uid
        FROM {conn} c
        WHERE a.evidence_id = %s AND c.evidence_id = a.evidence_id AND a.uid = ''
          AND c.proto = a.proto
          AND ((c.src_ip = a.src_ip AND c.dst_ip = a.dst_ip
                AND c.src_port IS NOT DISTINCT FROM a.src_port AND c.dst_port IS NOT DISTINCT FROM a.dst_port)
            OR (c.src_ip = a.dst_ip AND c.dst_ip = a.src_ip
                AND c.src_port IS NOT DISTINCT FROM a.dst_port AND c.dst_port IS NOT DISTINCT FROM a.src_port))
          AND a.ts BETWEEN c.ts - interval '1 second'
                       AND c.ts + make_interval(secs => coalesce(c.duration, 0) + 1)
    """  # noqa: S608 - table names come from model meta
    with connection.cursor() as cur:
        cur.execute(sql, [str(evidence_id)])
        return cur.rowcount
