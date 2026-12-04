"""Render a report snapshot to PDF (ReportLab), CSV (findings) or JSON.

Rendering only reads the snapshot: the same snapshot always produces the same content, and
every page footer carries the snapshot's SHA-256.
"""

from __future__ import annotations

import csv
import io
import json
from xml.sax.saxutils import escape

SEV_COLOURS = {"critical": "#b91c1c", "high": "#dc2626", "medium": "#d97706", "low": "#2563eb", "info": "#64748b"}


def to_json(snapshot: dict) -> bytes:
    return json.dumps(snapshot, indent=2, sort_keys=True, default=str).encode()


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text  # no formula injection


def to_csv(snapshot: dict) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["category", "severity", "confidence", "status", "title", "rule", "attack", "src_ip", "dst_ip",
                "first_seen", "last_seen", "events", "evidence", "explanation", "verdict", "triaged_by"])
    for category in ("confirmed", "open", "dismissed"):
        for f in snapshot["findings"].get(category, []):
            w.writerow([_cell(x) for x in (
                category, f["severity"], f["confidence"], f["status"], f["title"], f["rule_id"],
                " ".join(t["id"] for t in f["attack"]), f["src_ip"], f["dst_ip"], f["first_seen"], f["last_seen"],
                f["event_count"], f["evidence"], f["explanation"], f["verdict_note"], f["triaged_by"])])
    return buf.getvalue().encode("utf-8-sig")


def to_pdf(snapshot: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9.5, textColor=colors.HexColor("#334155"))
    mono = ParagraphStyle("mono", parent=small, fontName="Courier", fontSize=7, leading=9)
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=18, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=4,
                        textColor=colors.HexColor("#0f172a"))
    h3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=10.5, spaceBefore=6, spaceAfter=2)

    def p(text, style=body):
        return Paragraph(escape(str(text or "")).replace("\n", "<br/>"), style)

    def table(rows, widths, header=True):
        t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        t.setStyle(TableStyle([
            ("FONT", (0, 0), (-1, -1), "Helvetica", 7.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, 0) if header else (0, 0), colors.HexColor("#f1f5f9")),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ]))
        return t

    snap, inv, rep = snapshot, snapshot["investigation"], snapshot["report"]
    sha = snap["integrity"]["sha256"]
    story = []
    W = A4[0] - 30 * mm

    story += [p(f"{inv['case_number']} · {rep['status'].upper()}", small), Paragraph(escape(rep["title"]), h1),
              p(f"Investigation: {inv['title']}"),
              p(f"Lead: {inv['lead'] or '—'} · Team: {', '.join(inv['members']) or '—'} · Priority: {inv['priority']}"
                f" · Status: {inv['status']}", small),
              p(f"Generated {rep['generated_at']} by {rep['generated_by']}. Snapshot SHA-256: {sha}", small),
              Spacer(1, 6)]
    if rep["status"] != "final":
        story.append(p("DRAFT: this report has not been finalised and its content may still change.", small))

    story.append(Paragraph("1. Executive summary", h2))
    story.append(p(snap["conclusions"]["summary"] or "No executive summary has been written."))

    f = snap["findings"]
    story.append(Paragraph("2. Analyst conclusions", h2))
    story.append(p(snap["conclusions"]["conclusions"] or "No conclusions recorded."))
    story.append(p(f"Confirmed findings: {len(f['confirmed'])} · Open hypotheses: {len(f['open'])} · "
                   f"Dismissed: {len(f.get('dismissed', []))} · "
                   f"Suppressed by allowlist: {f.get('suppressed_count', 0)}",
                   small))

    def findings_section(title, items, intro):
        story.append(Paragraph(title, h2))
        story.append(p(intro, small))
        if not items:
            story.append(p("None.", small))
        for i, d in enumerate(items, 1):
            colour = SEV_COLOURS.get(d["severity"], "#334155")
            block = [Paragraph(f'<font color="{colour}">[{d["severity"].upper()}]</font> {i}. {escape(d["title"])}',
                               h3),
                     p(d["explanation"]),
                     p(f"Rule {d['rule_id']} ({d['source']}), confidence {d['confidence']}/100 · "
                       f"{d['first_seen']} → {d['last_seen']} · {d['event_count']} events · evidence "
                       f"{d['evidence']}", small)]
            if d["attack"]:
                block.append(p("ATT&CK: " + "; ".join(f"{t['id']} {t['name']} ({t['tactic']})" for t in d["attack"]),
                               small))
            if d["verdict_note"]:
                block.append(p(f"Analyst verdict ({d['status']}, {d['triaged_by'] or '—'}): {d['verdict_note']}", body))
            if d["uids"]:
                block.append(p("Supporting Zeek uids: " + ", ".join(d["uids"][:10]), mono))
            story.append(KeepTogether(block))

    findings_section("3. Confirmed findings", f["confirmed"],
                     "Detections an analyst reviewed and marked as true positives. These are conclusions.")
    if f["open"]:
        findings_section("4. Open hypotheses", f["open"],
                         "Rule-generated detections not yet confirmed or dismissed. These are hypotheses, not "
                         "conclusions.")
    if f.get("dismissed"):
        findings_section("4b. Dismissed detections", f["dismissed"],
                         "Detections an analyst judged benign or false positive, with the reason.")

    if snap["attack"]:
        story.append(Paragraph("5. MITRE ATT&CK coverage", h2))
        rows = [["Tactic", "Technique", "Confirmed", "Open"]] + [
            [t["tactic"], f"{t['id']} {t['name']}", t["confirmed"], t["open"]] for t in snap["attack"]]
        story.append(table(rows, [W * 0.25, W * 0.55, W * 0.1, W * 0.1]))

    if snap["indicators"]:
        story.append(Paragraph("6. Indicators of compromise", h2))
        rows = [["Type", "Value", "Severity", "Seen", "Source"]] + [
            [i["type"], p(i["value"], mono), i["severity"], i["sightings"] if i["seen"] else "no", i["source"] or "—"]
            for i in snap["indicators"]]
        story.append(table(rows, [W * 0.1, W * 0.48, W * 0.12, W * 0.1, W * 0.2]))

    story.append(PageBreak())
    story.append(Paragraph("7. Evidence and chain of custody (observed facts)", h2))
    for ev in snap["evidence"]:
        story.append(Paragraph(escape(ev["name"]), h3))
        rows = [["Size", f"{ev['size_bytes']:,} bytes ({ev['format']})"], ["SHA-256", p(ev["sha256"], mono)],
                ["SHA-1", p(ev["sha1"], mono)], ["MD5", p(ev["md5"], mono)],
                ["Acquired", ev["acquired_at"] or "not recorded"], ["Source", ev["source"] or "—"],
                ["Uploaded", f"{ev['uploaded_at']} by {ev['uploaded_by']}"],
                ["Integrity", f"{ev['integrity']} (last verified {ev['last_verified'] or 'at upload'})"]]
        story.append(table(rows, [W * 0.18, W * 0.82], header=False))
        if ev.get("custody"):
            rows = [["Time (UTC)", "Action", "By"]] + [[c["at"], c["action"], c["actor"]] for c in ev["custody"]]
            story.append(Spacer(1, 3))
            story.append(table(rows, [W * 0.38, W * 0.32, W * 0.3]))

    t = snap.get("telemetry")
    if t:
        story.append(Paragraph("8. Network telemetry summary (observed facts)", h2))
        c = t["counts"]
        story.append(p(f"{c['connections']:,} connections, {c['dns']:,} DNS, {c['http']:,} HTTP, {c['tls']:,} TLS "
                       f"transactions, {c['files']:,} files; {t['unique_hosts']:,} hosts; {t['total_bytes']:,} bytes; "
                       f"from {t['first_seen']} to {t['last_seen']}."))
        if t["top_talkers"]:
            rows = [["Top talkers (by bytes)", "Bytes", "Connections"]] + [
                [x["src_ip"], f"{x['bytes']:,}", x["connections"]] for x in t["top_talkers"][:8]]
            story.append(table(rows, [W * 0.5, W * 0.3, W * 0.2]))

    if snap["timeline"]:
        story.append(Paragraph("9. Timeline", h2))
        rows = [["Time (UTC)", "Lane", "Event"]] + [
            [e["ts"][:19].replace("T", " "), e["lane"], p(e["title"], small)] for e in snap["timeline"][:300]]
        story.append(table(rows, [W * 0.2, W * 0.1, W * 0.7]))

    if snap["notes"]:
        story.append(Paragraph("10. Investigation notes", h2))
        for n in snap["notes"]:
            story.append(p(f"{n['at']} · {n['author']}{' · pinned' if n['pinned'] else ''}", small))
            story.append(p(n["body"]))
            story.append(Spacer(1, 3))

    m = snap["methodology"]
    story.append(Paragraph("11. Methodology", h2))
    story.append(p(m["statement"]))
    story.append(p("Pipelines: " + (", ".join(m["pipelines"]) or "—"), small))
    story.append(p("Tools: " + ("; ".join(f"{k}: {v}" for k, v in sorted(m["tools"].items())) or "—"), small))
    story.append(p("Suricata rule files: " + (", ".join(m["suricata_rule_files"]) or "—"), small))
    story.append(p("Detection rules enabled: " + ", ".join(r["id"] for r in m["rules"]), small))
    for cap in m["captures"]:
        digests = ", ".join(f"{k} {v[:16]}…" for k, v in sorted(cap["log_sha256"].items()))
        story.append(p(f"{cap['evidence']}: {digests}", mono))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 6.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(15 * mm, 9 * mm, f"Tracehound · {inv['case_number']} · {rep['status']} · SHA-256 {sha}")
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=16 * mm, title=rep["title"], author="Tracehound",
                            subject=f"{inv['case_number']} report")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
