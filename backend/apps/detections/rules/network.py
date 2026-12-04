"""Behavioural network detections over normalised Zeek telemetry.

Every rule explains itself with the numbers that made it fire, records the Zeek uids of
supporting events, and says what it cannot see (``limitations``). Heavy aggregation runs
in PostgreSQL; Python only post-processes the (small) candidate groups.
"""

from __future__ import annotations

import datetime as dt
import re
import statistics

from apps.telemetry.models import Connection, DnsEvent, ExtractedFile, HttpEvent, SensorAlert, TlsEvent

from .base import (
    Context,
    Finding,
    Param,
    Rule,
    fmt_bytes,
    fmt_span,
    registered_domain,
    shannon_entropy,
)

CONN = Connection._meta.db_table
FAILED_STATES = ("REJ", "S0", "RSTOS0", "RSTR", "SH", "SHR", "OTH")


def _ts(epoch: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(epoch, dt.UTC)


def _uids(values, limit: int = 200) -> list[str]:
    out = []
    for v in values or []:
        if v and v not in out:
            out.append(v)
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------------------------
class PortScan(Rule):
    id = "port_scan"
    name = "Port scan / host sweep"
    description = ("One source probes many distinct host:port pairs, and most probes are rejected or go "
                   "unanswered.")
    techniques = ["T1046"]
    severity = "medium"
    params = {
        "min_targets": Param(100, "Distinct (destination, port) pairs probed by one source.", 10, 1_000_000),
        "min_failed_ratio": Param(0.6, "Share of probes that were rejected or unanswered (REJ, S0, RSTOS0, …).",
                                  0.0, 1.0),
    }
    limitations = ("Slow scans spread across several captures are evaluated per capture. Scans through a proxy "
                   "or NAT appear to come from the proxy.")
    recommendations = [
        "Identify the owner and purpose of the scanning host; authorised vulnerability scanners belong on the "
        "allowlist.",
        "Check which probed ports answered (listed in entities) and whether the source later connected to them.",
        "If the source is internal and unexpected, treat it as possibly compromised and look for earlier C2.",
    ]

    def run(self, ctx: Context, p: dict):
        candidates = ctx.query(
            f"SELECT src_ip, count(*) FROM (SELECT DISTINCT src_ip, dst_ip, dst_port FROM {CONN} "  # noqa: S608
            "WHERE evidence_id = %s AND proto IN ('tcp', 'udp')) pairs GROUP BY src_ip HAVING count(*) >= %s",
            [ctx.evidence_id, p["min_targets"]])
        for src, pairs in candidates:
            src = str(src)
            (total, failed, hosts, ports, first, last, uids), = ctx.query(
                f"SELECT count(*), count(*) FILTER (WHERE conn_state = ANY(%s)), count(DISTINCT dst_ip), "  # noqa: S608
                f"count(DISTINCT dst_port), min(ts), max(ts), "
                f"(array_agg(uid ORDER BY ts) FILTER (WHERE conn_state = ANY(%s)))[1:200] "
                f"FROM {CONN} WHERE evidence_id = %s AND src_ip = %s AND proto IN ('tcp', 'udp')",
                [list(FAILED_STATES), list(FAILED_STATES), ctx.evidence_id, src])
            ratio = failed / total if total else 0
            if ratio < p["min_failed_ratio"]:
                continue
            top = ctx.query(
                f"SELECT dst_ip, count(DISTINCT dst_port) n FROM {CONN} WHERE evidence_id = %s AND src_ip = %s "  # noqa: S608
                "GROUP BY dst_ip ORDER BY n DESC LIMIT 3", [ctx.evidence_id, src])
            answered = ctx.query(
                f"SELECT DISTINCT dst_ip, dst_port FROM {CONN} WHERE evidence_id = %s AND src_ip = %s "  # noqa: S608
                "AND NOT (conn_state = ANY(%s)) ORDER BY dst_ip, dst_port LIMIT 25",
                [ctx.evidence_id, src, list(FAILED_STATES)])
            sweep = hosts > ports
            kind = "Host sweep" if sweep else "Port scan"
            main_dst = str(top[0][0]) if top and not sweep else None
            span = (last - first).total_seconds()
            target = f"{hosts} hosts" if sweep else f"{ports} ports on {main_dst}" + (
                f" and {hosts - 1} other hosts" if hosts > 1 else "")
            yield Finding(
                key=(src,), title=f"{kind} from {src}", src_ip=src, dst_ip=main_dst,
                severity="high" if pairs >= 1000 else "medium",
                confidence=min(95, 50 + int(ratio * 45)),
                explanation=(f"{src} probed {pairs} distinct host:port pairs ({target}) in {fmt_span(span)}; "
                             f"{failed} of {total} attempts ({ratio:.0%}) were rejected or unanswered."),
                first_seen=first, last_seen=last, event_count=total, uids=_uids(uids),
                entities={"targets": [{"ip": str(d), "ports": n} for d, n in top],
                          "answered": [f"{d}:{port}" for d, port in answered]},
                metrics={"pairs": pairs, "attempts": total, "failed": failed, "failed_ratio": round(ratio, 3),
                         "hosts": hosts, "ports": ports, "duration_s": round(span, 1)},
                pivot={"tab": "connections", "src_ip": src},
            )


# --------------------------------------------------------------------------------------------
class Beaconing(Rule):
    id = "beaconing"
    name = "Periodic beaconing"
    description = ("Repeated connections from one host to one external service at a near-constant interval, "
                   "measured by the coefficient of variation (CV) of the gaps between connections.")
    techniques = ["T1071.001", "T1573"]
    severity = "high"
    params = {
        "min_connections": Param(10, "Connections needed before timing is judged.", 4, 100_000),
        "max_cv": Param(0.2, "Highest jitter (CV of inter-arrival gaps) still treated as a beacon.", 0.0, 2.0),
        "min_interval": Param(10.0, "Ignore intervals shorter than this many seconds (bulk/parallel traffic).",
                              0.0, 86400.0),
        "include_internal": Param(False, "Also evaluate traffic between home-network hosts."),
    }
    limitations = ("Beacons with large random jitter (CV above the threshold) or that rotate destinations are "
                   "not caught. Legitimate pollers (update checks, NTP, monitoring) look identical: allowlist "
                   "them.")
    recommendations = [
        "Look up the destination and any domain that resolved to it (entities.domains).",
        "Follow one of the streams to see what is being sent; check the payload size per beacon.",
        "Find the process on the source host making the connections (EDR, netstat, Sysmon event 3).",
    ]

    def run(self, ctx: Context, p: dict):
        where, args = "", []
        if not p["include_internal"]:
            frag, args = ctx.internal_sql("dst_ip")
            where = f"AND NOT {frag}"
        rows = ctx.query(
            f"SELECT src_ip, dst_ip, dst_port, proto, count(*), "  # noqa: S608
            f"(array_agg(extract(epoch FROM ts)::float8 ORDER BY ts))[1:5000], "
            f"avg(coalesce(orig_bytes, 0)), avg(coalesce(resp_bytes, 0)), min(ts), max(ts), "
            f"(array_agg(uid ORDER BY ts))[1:200] "
            f"FROM {CONN} WHERE evidence_id = %s {where} GROUP BY 1, 2, 3, 4 HAVING count(*) >= %s",
            [ctx.evidence_id, *args, p["min_connections"]])
        for src, dst, port, proto, n, times, avg_out, avg_in, first, last, uids in rows:
            src, dst = str(src), str(dst)
            starts = [times[0]]
            for t in times[1:]:
                if t - starts[-1] >= 1.0:  # parallel connections within a second count as one beacon
                    starts.append(t)
            gaps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
            if len(gaps) < p["min_connections"] - 1:
                continue
            trimmed = sorted(gaps)
            if len(trimmed) >= 20:  # drop the extreme 5% each side: one missed beacon must not hide it
                cut = len(trimmed) // 20
                trimmed = trimmed[cut:-cut]
            mean = statistics.fmean(trimmed)
            if mean < p["min_interval"]:
                continue
            cv = statistics.pstdev(trimmed) / mean if mean else 1.0
            if cv > p["max_cv"]:
                continue
            confidence = 90 if cv <= 0.05 else 80 if cv <= 0.1 else 65
            if n >= 50:
                confidence = min(95, confidence + 5)
            domains = ctx.names_for(dst)
            dest = f"{dst}:{port}/{proto}" + (f" ({domains[0]})" if domains else "")
            span = (last - first).total_seconds()
            yield Finding(
                key=(src, dst, port, proto), title=f"Beaconing from {src} to {domains[0] if domains else dst}",
                src_ip=src, dst_ip=dst, severity=self.severity, confidence=confidence,
                explanation=(f"{n} connections from {src} to {dest} at a regular {mean:.1f} s interval "
                             f"(jitter CV {cv:.3f}) over {fmt_span(span)}; on average {fmt_bytes(avg_out)} sent and "
                             f"{fmt_bytes(avg_in)} received per connection."),
                first_seen=first, last_seen=last, event_count=n, uids=_uids(uids),
                entities={"domain": domains[0] if domains else "", "domains": domains, "dst_port": port,
                          "proto": proto},
                metrics={"connections": n, "interval_s": round(mean, 2), "cv": round(cv, 4),
                         "avg_bytes_out": round(float(avg_out)), "avg_bytes_in": round(float(avg_in)),
                         "duration_s": round(span, 1)},
                pivot={"tab": "connections", "src_ip": src, "dst_ip": dst},
            )


# --------------------------------------------------------------------------------------------
class DnsTunnel(Rule):
    id = "dns_tunnel"
    name = "DNS tunnelling"
    description = ("Many unique, long, high-entropy subdomains of one parent domain queried by one host, "
                   "often as TXT/NULL records: data encoded into DNS names.")
    techniques = ["T1071.004", "T1048"]
    severity = "high"
    params = {
        "min_unique_subdomains": Param(50, "Unique subdomains of one parent domain from one source.", 5, 1_000_000),
        "min_label_length": Param(24, "Average longest-label length that suggests encoded data.", 5, 63),
        "min_entropy": Param(4.0, "Average Shannon entropy (bits/char) of the subdomain part.", 1.0, 6.0),
        "ignore_domains": Param("in-addr.arpa,ip6.arpa,local", "Comma-separated parent domains never evaluated."),
    }
    limitations = ("Low-and-slow tunnels below the unique-subdomain threshold are missed. Some CDNs and "
                   "anti-virus cloud lookups use long random labels: allowlist their domains.")
    recommendations = [
        "Check who owns the parent domain and when it was registered.",
        "Block or sinkhole the parent domain at the resolver; check other hosts for the same domain.",
        "Decode a few labels (base32/base64/hex) to see what left the network.",
    ]

    def run(self, ctx: Context, p: dict):
        ignore = {d.strip().lower() for d in p["ignore_domains"].split(",") if d.strip()}
        groups: dict[tuple[str, str], dict] = {}
        rows = (DnsEvent.objects.filter(evidence_id=ctx.evidence_id).exclude(query="")
                .values_list("src_ip", "query", "qtype_name", "ts", "uid").iterator(chunk_size=5000))
        for src, query, qtype, ts, uid in rows:
            name = query.lower().rstrip(".")
            parent = registered_domain(name)
            if parent in ignore or any(parent.endswith("." + i) for i in ignore) or name == parent:
                continue
            sub = name[: -len(parent) - 1]
            g = groups.setdefault((src, parent), {"subs": set(), "count": 0, "txt": 0, "len": 0, "ent": 0.0,
                                                  "first": ts, "last": ts, "uids": [], "samples": []})
            g["count"] += 1
            g["txt"] += qtype in ("TXT", "NULL")
            g["first"], g["last"] = min(g["first"], ts), max(g["last"], ts)
            if len(g["uids"]) < 200 and uid:
                g["uids"].append(uid)
            if sub not in g["subs"] and len(g["subs"]) < 20_000:
                g["subs"].add(sub)
                g["len"] += max(len(label) for label in sub.split("."))
                g["ent"] += shannon_entropy(sub.replace(".", ""))
                if len(g["samples"]) < 3:
                    g["samples"].append(name)
        for (src, parent), g in groups.items():
            unique = len(g["subs"])
            if unique < p["min_unique_subdomains"]:
                continue
            avg_len, avg_ent = g["len"] / unique, g["ent"] / unique
            long_labels, random_labels = avg_len >= p["min_label_length"], avg_ent >= p["min_entropy"]
            if not (long_labels or random_labels):
                continue
            txt_ratio = g["txt"] / g["count"]
            confidence = min(95, 60 + (15 if txt_ratio > 0.5 else 0) + (15 if long_labels and random_labels else 0))
            span = (g["last"] - g["first"]).total_seconds()
            yield Finding(
                key=(src, parent), title=f"DNS tunnelling via {parent} from {src}", src_ip=src,
                severity=self.severity, confidence=confidence,
                explanation=(f"{src} queried {unique} unique subdomains of {parent} ({g['count']} queries) in "
                             f"{fmt_span(span)}; average longest label {avg_len:.0f} characters, entropy "
                             f"{avg_ent:.2f} bits/char; {txt_ratio:.0%} were TXT/NULL queries."),
                first_seen=g["first"], last_seen=g["last"], event_count=g["count"], uids=g["uids"],
                entities={"domain": parent, "samples": g["samples"]},
                metrics={"unique_subdomains": unique, "queries": g["count"], "avg_label_length": round(avg_len, 1),
                         "avg_entropy": round(avg_ent, 2), "txt_null_ratio": round(txt_ratio, 3)},
                pivot={"tab": "dns", "src_ip": src, "query": parent},
            )


# --------------------------------------------------------------------------------------------
class DgaActivity(Rule):
    id = "dga"
    name = "Domain generation algorithm (NXDOMAIN storm)"
    description = ("One host receives many NXDOMAIN answers for distinct, random-looking names: the pattern of "
                   "malware trying generated domains until one resolves.")
    techniques = ["T1568.002"]
    severity = "medium"
    params = {
        "min_nxdomain": Param(25, "NXDOMAIN answers needed from one source.", 5, 1_000_000),
        "min_unique": Param(20, "Distinct failed names needed.", 5, 1_000_000),
        "min_entropy": Param(3.0, "Average entropy of the leftmost label of failed names.", 1.0, 6.0),
    }
    limitations = ("Wordlist-based DGAs produce readable names with low entropy and can fall below the "
                   "threshold. Misconfigured search suffixes also cause NXDOMAIN bursts, but with readable names.")
    recommendations = [
        "Check the names that did resolve (entities.resolved) and whether the host then connected to them.",
        "Isolate the host if any generated name resolved; DGA families are usually full implants.",
    ]

    def run(self, ctx: Context, p: dict):
        from django.db.models import Count, Max, Min

        rows = (DnsEvent.objects.filter(evidence_id=ctx.evidence_id, rcode_name="NXDOMAIN").values("src_ip")
                .annotate(n=Count("id"), u=Count("query", distinct=True), first=Min("ts"), last=Max("ts"))
                .filter(n__gte=p["min_nxdomain"], u__gte=p["min_unique"]))
        for r in rows:
            src = r["src_ip"]
            failed = list(DnsEvent.objects.filter(evidence_id=ctx.evidence_id, src_ip=src, rcode_name="NXDOMAIN")
                          .values_list("query", "uid").order_by("ts")[:1000])
            labels = [q.split(".")[0] for q, _ in failed if q]
            avg_ent = statistics.fmean(shannon_entropy(label) for label in labels) if labels else 0
            if avg_ent < p["min_entropy"]:
                continue
            window_end = r["last"] + dt.timedelta(minutes=10)
            resolved = []
            for q, answers in (DnsEvent.objects.filter(evidence_id=ctx.evidence_id, src_ip=src, rcode_name="NOERROR",
                                                       ts__gte=r["first"], ts__lte=window_end)
                               .exclude(answers=[]).values_list("query", "answers")):
                label = q.split(".")[0]
                if len(label) >= 10 and shannon_entropy(label) >= p["min_entropy"]:
                    resolved.append({"name": q, "answers": answers[:5]})
            contacted = []
            for item in resolved[:5]:
                ips = [a for a in item["answers"] if re.fullmatch(r"[0-9a-fA-F:.]+", a)]
                if ips and Connection.objects.filter(evidence_id=ctx.evidence_id, src_ip=src, dst_ip__in=ips).exists():
                    contacted.append(item["name"])
            severity = "high" if contacted else self.severity
            confidence = min(95, 55 + int((avg_ent - p["min_entropy"]) * 20) + (20 if resolved else 0))
            span = (r["last"] - r["first"]).total_seconds()
            text = (f"{src} received {r['n']} NXDOMAIN answers for {r['u']} distinct names in {fmt_span(span)}; "
                    f"the failed names have an average leftmost-label entropy of {avg_ent:.2f} bits/char.")
            if resolved:
                text += f" {len(resolved)} similar name(s) then resolved: {', '.join(x['name'] for x in resolved[:3])}."
            if contacted:
                text += f" The host connected to {', '.join(contacted)}."
            yield Finding(
                key=(src,), title=f"DGA-like NXDOMAIN storm from {src}", src_ip=src, severity=severity,
                confidence=max(40, confidence), explanation=text, first_seen=r["first"], last_seen=r["last"],
                event_count=r["n"], uids=_uids(u for _, u in failed),
                entities={"samples": [q for q, _ in failed[:5]], "resolved": resolved[:5], "contacted": contacted,
                          "domains": [x["name"] for x in resolved[:5]]},
                metrics={"nxdomain": r["n"], "unique": r["u"], "avg_entropy": round(avg_ent, 2),
                         "resolved": len(resolved)},
                pivot={"tab": "dns", "src_ip": src, "rcode_name": "NXDOMAIN"},
            )


# --------------------------------------------------------------------------------------------
class LargeOutbound(Rule):
    id = "data_exfiltration"
    name = "Large outbound transfer"
    description = ("An internal host sends far more data to one external destination than it receives: the "
                   "shape of an upload or exfiltration.")
    techniques = ["T1048", "T1041"]
    severity = "high"
    params = {
        "min_bytes": Param(10 * 1024 * 1024, "Bytes sent by the internal host to one destination.", 1024,
                           10**13),
        "min_ratio": Param(5.0, "Sent ÷ received must be at least this.", 1.0, 10**6),
    }
    limitations = ("Encrypted uploads to approved cloud storage look the same; allowlist sanctioned "
                   "destinations. Slow exfiltration below the byte threshold per capture is missed.")
    recommendations = [
        "Identify what was sent: follow the stream if unencrypted, or check the destination's reputation.",
        "Compare with the host's normal upload volume; check whether the destination is a sanctioned service.",
        "If unexpected, preserve the host and start a data-loss assessment.",
    ]

    def run(self, ctx: Context, p: dict):
        src_in, a1 = ctx.internal_sql("src_ip")
        dst_in, a2 = ctx.internal_sql("dst_ip")
        rows = ctx.query(
            f"SELECT src_ip, dst_ip, sum(coalesce(orig_bytes, 0)), sum(coalesce(resp_bytes, 0)), count(*), "  # noqa: S608
            f"min(ts), max(ts + make_interval(secs => coalesce(duration, 0))), array_agg(DISTINCT dst_port), "
            f"(array_agg(uid ORDER BY orig_bytes DESC NULLS LAST))[1:50] "
            f"FROM {CONN} WHERE evidence_id = %s AND {src_in} AND NOT {dst_in} "
            f"GROUP BY 1, 2 HAVING sum(coalesce(orig_bytes, 0)) >= %s",
            [ctx.evidence_id, *a1, *a2, p["min_bytes"]])
        for src, dst, out, inbound, n, first, last, ports, uids in rows:
            src, dst, out, inbound = str(src), str(dst), int(out), int(inbound)
            ratio = out / max(inbound, 1)
            if ratio < p["min_ratio"]:
                continue
            ports = sorted(x for x in ports if x is not None)[:10]
            upload = (HttpEvent.objects.filter(evidence_id=ctx.evidence_id, src_ip=src, dst_ip=dst)
                      .order_by("-request_body_len").values("method", "host", "uri", "user_agent",
                                                              "request_body_len").first())
            techniques = list(self.techniques)
            text = (f"{src} sent {fmt_bytes(out)} to {dst} (ports {', '.join(map(str, ports))}) in {n} connection(s) "
                    f"and received only {fmt_bytes(inbound)} (ratio {ratio:,.0f}:1).")
            if upload and (upload["request_body_len"] or 0) > 0:
                techniques.append("T1048.003")
                text += (f" Largest unencrypted HTTP upload: {upload['method']} {upload['host']}{upload['uri']} "
                         f"({fmt_bytes(upload['request_body_len'])}, User-Agent '{upload['user_agent'][:60]}').")
            domains = ctx.names_for(dst)
            confidence = min(90, 55 + (10 if ratio >= 20 else 0) + (10 if not set(ports) <= {80, 443} else 0)
                             + (10 if upload else 0))
            yield Finding(
                key=(src, dst), title=f"Large outbound transfer from {src} to {domains[0] if domains else dst}",
                src_ip=src, dst_ip=dst, severity=self.severity, confidence=confidence, explanation=text,
                first_seen=first, last_seen=last, event_count=n, uids=_uids(uids), techniques=techniques,
                entities={"domain": domains[0] if domains else "", "domains": domains, "ports": ports,
                          "http_upload": upload or {}},
                metrics={"bytes_out": out, "bytes_in": inbound, "ratio": round(ratio, 1), "connections": n},
                pivot={"tab": "connections", "src_ip": src, "dst_ip": dst},
            )


# --------------------------------------------------------------------------------------------
class LongConnection(Rule):
    id = "long_connection"
    name = "Long-lived connection"
    description = "A single session to an external host lasting hours: interactive access, tunnels or C2."
    techniques = ["T1572", "T1071"]
    severity = "medium"
    params = {
        "min_duration": Param(3600.0, "Minimum session length in seconds.", 60.0, 10**7),
        "include_internal": Param(False, "Also evaluate sessions between home-network hosts."),
    }
    limitations = ("Zeek splits sessions that outlive its inactivity timeout, and captures cut sessions at "
                   "their edges, so a long session may appear as several shorter ones. Streaming media, VPNs "
                   "and websockets are long by design.")
    recommendations = [
        "Confirm who opened the session and whether remote access to that destination is approved.",
        "For SSH/RDP, check authentication logs on both ends for the session's time window.",
    ]

    def run(self, ctx: Context, p: dict):
        where, args = "", []
        if not p["include_internal"]:
            frag, args = ctx.internal_sql("dst_ip")
            where = f"AND NOT {frag}"
        rows = ctx.query(
            f"SELECT src_ip, dst_ip, dst_port, proto, max(service), count(*), max(duration), "  # noqa: S608
            f"sum(coalesce(orig_bytes, 0) + coalesce(resp_bytes, 0)), sum(coalesce(orig_pkts, 0) + "
            f"coalesce(resp_pkts, 0)), min(ts), max(ts + make_interval(secs => duration)), array_agg(uid) "
            f"FROM {CONN} WHERE evidence_id = %s AND duration >= %s {where} GROUP BY 1, 2, 3, 4",
            [ctx.evidence_id, p["min_duration"], *args])
        for src, dst, port, proto, service, n, longest, total, pkts, first, last, uids in rows:
            src, dst, total, pkts = str(src), str(dst), int(total), int(pkts)
            techniques = list(self.techniques)
            if port == 22 or service == "ssh":
                techniques.append("T1021.004")
            label = f"{dst}:{port}/{proto}" + (f" ({service})" if service else "")
            yield Finding(
                key=(src, dst, port, proto), title=f"Long-lived {service or proto} session {src} → {dst}:{port}",
                src_ip=src, dst_ip=dst, severity=self.severity, confidence=50,
                explanation=(f"{src} held {n} session(s) to {label}; the longest lasted {fmt_span(longest)} and "
                             f"carried {fmt_bytes(total)} in {pkts:,} packets in total."),
                first_seen=first, last_seen=last, event_count=n, uids=_uids(uids), techniques=techniques,
                entities={"dst_port": port, "service": service or ""},
                metrics={"longest_s": round(longest, 1), "sessions": n, "bytes": total, "packets": pkts},
                pivot={"tab": "connections", "src_ip": src, "dst_ip": dst, "port": port},
            )


# --------------------------------------------------------------------------------------------
class BruteForce(Rule):
    id = "brute_force"
    name = "Authentication brute force"
    description = ("Many short sessions from one source to an authentication service within a short window: "
                   "password guessing.")
    techniques = ["T1110", "T1110.001"]
    severity = "high"
    params = {
        "min_attempts": Param(30, "Sessions within the window.", 5, 1_000_000),
        "window_seconds": Param(600, "Sliding window length.", 10, 86400),
        "ports": Param("21,22,23,25,110,143,445,1433,3306,3389,5432,5900",
                       "Comma-separated authentication service ports."),
    }
    limitations = ("Spraying (one attempt per account across many hosts) and slow guessing below the window "
                   "rate are missed. Whether a login succeeded cannot be seen in encrypted protocols; the rule "
                   "only flags a session that looks different (much larger) as a *possible* success.")
    recommendations = [
        "Check authentication logs on the target for failures and any success from this source.",
        "Block the source; if it is internal, investigate it as a compromised host.",
        "Review the 'possible success' session first, if one is listed.",
    ]

    def run(self, ctx: Context, p: dict):
        try:
            ports = sorted({int(x) for x in p["ports"].split(",") if x.strip()})
        except ValueError:
            ports = [22, 3389]
        rows = ctx.query(
            f"SELECT src_ip, dst_ip, dst_port, count(*), "  # noqa: S608
            f"(array_agg(extract(epoch FROM ts)::float8 ORDER BY ts))[1:20000], "
            f"(array_agg(coalesce(orig_bytes, 0) + coalesce(resp_bytes, 0) ORDER BY ts))[1:20000], "
            f"(array_agg(uid ORDER BY ts))[1:20000], min(ts), max(ts) "
            f"FROM {CONN} WHERE evidence_id = %s AND proto = 'tcp' AND dst_port = ANY(%s) "
            f"GROUP BY 1, 2, 3 HAVING count(*) >= %s",
            [ctx.evidence_id, ports, p["min_attempts"]])
        for src, dst, port, n, times, sizes, uids, first, last in rows:
            src, dst = str(src), str(dst)
            best, lo = 0, 0
            for hi in range(len(times)):
                while times[hi] - times[lo] > p["window_seconds"]:
                    lo += 1
                best = max(best, hi - lo + 1)
            if best < p["min_attempts"]:
                continue
            median = statistics.median(sizes) or 1
            outliers = [(u, s) for u, s in zip(uids, sizes, strict=False) if s > 5 * median and s > 5000]
            severity = "critical" if outliers else self.severity
            text = (f"{src} opened {n} sessions to {dst}:{port}, up to {best} within {fmt_span(p['window_seconds'])}; "
                    f"the median session carried {fmt_bytes(median)}, consistent with failed logins.")
            if outliers:
                text += (f" {len(outliers)} session(s) were over 5× larger than the median: a possible successful "
                         f"login to verify (uid {outliers[0][0]}).")
            yield Finding(
                key=(src, dst, port), title=f"Brute force against {dst}:{port} from {src}", src_ip=src, dst_ip=dst,
                severity=severity, confidence=85 if best >= 2 * p["min_attempts"] else 70, explanation=text,
                first_seen=first, last_seen=last, event_count=n, uids=_uids(uids),
                entities={"dst_port": port, "possible_success": [u for u, _ in outliers[:5]]},
                metrics={"attempts": n, "max_in_window": best, "median_bytes": median,
                         "duration_s": round((last - first).total_seconds(), 1)},
                pivot={"tab": "connections", "src_ip": src, "dst_ip": dst, "port": port},
            )


# --------------------------------------------------------------------------------------------
def _cn(subject: str) -> str:
    m = re.search(r"CN=([^,]+)", subject or "")
    return m.group(1).strip().lower() if m else ""


def _name_matches(sni: str, names: list[str]) -> bool:
    sni = sni.lower()
    for n in names:
        n = n.lower()
        if n == sni or (n.startswith("*.") and sni.endswith(n[1:]) and sni.count(".") == n.count(".")):
            return True
    return False


class SuspiciousTls(Rule):
    id = "suspicious_tls"
    name = "Self-signed or expired certificate on an external server"
    description = ("TLS sessions to an external server presenting a self-signed, expired or not-yet-valid "
                   "certificate; a name mismatch with the SNI adds weight.")
    techniques = ["T1573.002"]
    severity = "medium"
    params = {"include_internal": Param(False, "Also evaluate internal servers (internal CAs are common).")}
    limitations = ("TLS 1.3 encrypts the certificate, so only the SNI is visible and this rule cannot judge "
                   "it. Untrusted-but-private CAs are deliberately not flagged.")
    recommendations = [
        "Check whether the destination is a known service; legitimate public services rarely use self-signed "
        "certificates.",
        "Correlate with beaconing or DNS detections for the same destination.",
    ]

    def run(self, ctx: Context, p: dict):
        groups: dict[tuple, dict] = {}
        for t in (TlsEvent.objects.filter(evidence_id=ctx.evidence_id).exclude(cert_fingerprint="")
                  .values("src_ip", "dst_ip", "dst_port", "server_name", "subject", "issuer", "san_dns",
                          "self_signed", "not_valid_before", "not_valid_after", "cert_fingerprint", "ts", "uid")
                  .iterator(chunk_size=2000)):
            if not p["include_internal"] and ctx.is_internal(t["dst_ip"]):
                continue
            reasons = []
            if t["self_signed"]:
                reasons.append("self-signed")
            if t["not_valid_after"] and t["not_valid_after"] < t["ts"]:
                reasons.append(f"expired {(t['ts'] - t['not_valid_after']).days} days before the session")
            if t["not_valid_before"] and t["not_valid_before"] > t["ts"]:
                reasons.append("not yet valid")
            if not reasons:
                continue
            if t["server_name"] and not _name_matches(t["server_name"], [_cn(t["subject"]), *t["san_dns"]]):
                reasons.append(f"issued to '{_cn(t['subject']) or t['subject']}', not the requested "
                               f"'{t['server_name']}'")
            key = (t["src_ip"], t["dst_ip"], t["cert_fingerprint"])
            g = groups.setdefault(key, {"n": 0, "first": t["ts"], "last": t["ts"], "uids": [], "reasons": reasons,
                                        "t": t})
            g["n"] += 1
            g["first"], g["last"] = min(g["first"], t["ts"]), max(g["last"], t["ts"])
            if t["uid"] and len(g["uids"]) < 200:
                g["uids"].append(t["uid"])
        for (src, dst, fp), g in groups.items():
            t, reasons = g["t"], g["reasons"]
            name = t["server_name"] or dst
            yield Finding(
                key=(src, dst, fp), title=f"Untrustworthy certificate from {name}", src_ip=src, dst_ip=dst,
                severity="high" if len(reasons) >= 3 else self.severity, confidence=min(90, 45 + 15 * len(reasons)),
                explanation=(f"{g['n']} TLS session(s) from {src} to {dst}:{t['dst_port']} "
                             f"(SNI '{t['server_name'] or '-'}') "
                             f"received a certificate that is {'; '.join(reasons)}. Subject '{t['subject']}', "
                             f"issuer '{t['issuer']}', SHA-1 {fp}."),
                first_seen=g["first"], last_seen=g["last"], event_count=g["n"], uids=g["uids"],
                entities={"domain": t["server_name"], "fingerprint": fp, "subject": t["subject"],
                          "issuer": t["issuer"], "reasons": reasons},
                metrics={"sessions": g["n"]},
                pivot={"tab": "tls", "src_ip": src, "dst_ip": dst},
            )


# --------------------------------------------------------------------------------------------
SCRIPTED_AGENTS = ("powershell", "curl/", "wget/", "certutil", "bitsadmin", "python-requests", "python-urllib",
                   "winhttp", "microsoft bits")
EXEC_EXTENSIONS = (".exe", ".dll", ".scr", ".msi", ".ps1", ".hta", ".bat", ".vbs", ".jar", ".elf", ".bin")


class ExecutableDownload(Rule):
    id = "executable_download"
    name = "Executable downloaded from an external host"
    description = ("An executable file (by content type, not extension) transferred from an external server, "
                   "weighted up when fetched by a scripting tool or from a bare IP address.")
    techniques = ["T1105"]
    severity = "medium"
    params = {}
    limitations = ("Downloads over HTTPS are invisible to content inspection unless TLS is intercepted "
                   "upstream. Software updates from vendors also deliver executables: allowlist update hosts.")
    recommendations = [
        "Look the SHA-256 up in your malware intelligence (add it as an IOC to hunt across cases).",
        "Download the carved file only to an isolated analysis machine and detonate it in a sandbox.",
        "Check whether the file was executed on the host (EDR, Prefetch, Amcache).",
    ]

    def run(self, ctx: Context, p: dict):
        files = (ExtractedFile.objects.filter(evidence_id=ctx.evidence_id)
                 .filter(mime_type__in=ExtractedFile.EXECUTABLE_MIME_TYPES).order_by("ts"))
        for f in files:
            server, client = f.dst_ip, f.src_ip
            if server and ctx.is_internal(server):
                continue
            http = None
            if f.uid:
                http = (HttpEvent.objects.filter(evidence_id=ctx.evidence_id, uid=f.uid)
                        .values("method", "host", "uri", "user_agent", "status_code").first())
            reasons = [f"content type {f.mime_type}"]
            techniques = list(self.techniques)
            severity, confidence = self.severity, 60
            ua = (http or {}).get("user_agent", "") or ""
            host = (http or {}).get("host", "") or ""
            if any(agent in ua.lower() for agent in SCRIPTED_AGENTS):
                reasons.append(f"fetched by a scripting tool ('{ua[:80]}')")
                severity, confidence = "high", confidence + 20
                if "powershell" in ua.lower():
                    techniques.append("T1059.001")
            if host and re.fullmatch(r"[0-9.:\[\]]+", host):
                reasons.append("requested from a bare IP address, not a domain name")
                severity, confidence = "high", confidence + 10
            uri = (http or {}).get("uri", "") or f.filename
            if uri and not uri.lower().split("?")[0].endswith(EXEC_EXTENSIONS):
                reasons.append(f"name '{uri[:80]}' hides the executable type")
                confidence += 5
            size = fmt_bytes(f.seen_bytes or 0)
            where = f"{host}{(http or {}).get('uri', '')}" if http else (server or "an external host")
            yield Finding(
                key=(f.sha256 or f.fuid, client), title=f"Executable downloaded by {client} from {host or server}",
                src_ip=client, dst_ip=server, severity=severity, confidence=min(95, confidence),
                explanation=(f"{client} downloaded a {size} executable from {where}: {'; '.join(reasons)}. "
                             f"SHA-256 {f.sha256 or 'not computed'}."),
                first_seen=f.ts, last_seen=f.ts, event_count=1, uids=_uids([f.uid]), techniques=techniques,
                entities={"sha256": f.sha256, "md5": f.md5, "fuid": f.fuid, "file_id": f.pk, "mime_type": f.mime_type,
                          "filename": f.filename or uri, "domain": host if not re.fullmatch(r"[0-9.:\[\]]+", host)
                          else "", "user_agent": ua, "extracted": bool(f.extracted_path)},
                metrics={"bytes": f.seen_bytes or 0},
                pivot={"tab": "files", "hash": f.sha256} if f.sha256 else {"tab": "files", "uid": f.uid},
            )


# --------------------------------------------------------------------------------------------
SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "info"}


class SuricataSignatures(Rule):
    id = "suricata"
    name = "Suricata signature matches"
    description = "Signature alerts from Suricata (bundled Tracehound rules plus any rule sets you add)."
    techniques = []
    severity = "medium"
    source = "suricata"
    params = {"min_severity": Param(3, "Lowest Suricata severity to raise (1 = highest, 4 = lowest).", 1, 4)}
    limitations = "Signatures only match what they were written for; quality depends on the rule set loaded."
    recommendations = [
        "Read the signature (sid) and its reference to understand what matched.",
        "Follow the matching stream to confirm the payload is malicious and not a false positive.",
    ]

    def run(self, ctx: Context, p: dict):
        from django.contrib.postgres.aggregates import ArrayAgg
        from django.db.models import Count, Max, Min

        alerts = SensorAlert.objects.filter(evidence_id=ctx.evidence_id, severity__lte=p["min_severity"])
        techniques_by_sid: dict[int, set[str]] = {}
        for sid, techs in alerts.values_list("signature_id", "techniques").distinct():
            techniques_by_sid.setdefault(sid, set()).update(techs or [])
        rows = (alerts.values("signature_id", "signature", "category", "severity", "src_ip", "dst_ip")
                .annotate(n=Count("id"), first=Min("ts"), last=Max("ts"), uids=ArrayAgg("uid")))
        for r in rows:
            techniques = sorted(techniques_by_sid.get(r["signature_id"], set()))
            yield Finding(
                key=(r["signature_id"], r["src_ip"], r["dst_ip"]), title=r["signature"], src_ip=r["src_ip"],
                dst_ip=r["dst_ip"], severity=SURICATA_SEVERITY.get(r["severity"], "medium"), confidence=75,
                explanation=(f"Suricata signature {r['signature_id']} ('{r['signature']}', "
                             f"{r['category'] or 'no category'}) matched {r['n']} time(s) between {r['src_ip']} "
                             f"and {r['dst_ip']}."),
                first_seen=r["first"], last_seen=r["last"], event_count=r["n"], uids=_uids(r["uids"]),
                techniques=techniques,
                entities={"signature_id": r["signature_id"], "category": r["category"]},
                metrics={"alerts": r["n"], "suricata_severity": r["severity"]},
                pivot={"tab": "alerts", "signature_id": r["signature_id"], "src_ip": r["src_ip"]},
            )
