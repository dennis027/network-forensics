"""Run rules over one evidence file and reconcile their findings with stored detections.

Re-running is safe: a detection is identified by ``(evidence, fingerprint)`` where the
fingerprint hashes the rule id and the finding's key. Existing detections are updated in
place (analyst triage is kept); findings that no longer fire are removed only if nobody
has triaged them yet.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from decimal import Decimal

from django.db import transaction
from django.utils import timezone

from apps.audit import actions
from apps.audit.services import record_event

from .models import SEVERITY_RANK, Detection, DetectionRun, RuleConfig, Suppression, TriageStatus
from .rules import REGISTRY, Context

logger = logging.getLogger(__name__)


def fingerprint(rule_id: str, key: tuple) -> str:
    return hashlib.sha256(json.dumps([rule_id, *map(str, key)]).encode()).hexdigest()


def effective_params(rule, config: RuleConfig | None) -> dict:
    params = {name: spec.default for name, spec in rule.params.items()}
    for name, value in ((config.params if config else {}) or {}).items():
        if name in rule.params:
            try:
                params[name] = rule.params[name].coerce(value)
            except ValueError:
                logger.warning("ignoring invalid %s.%s=%r", rule.id, name, value)
    return params


def enabled_rules(only: list[str] | None = None) -> list[tuple]:
    configs = {c.rule_id: c for c in RuleConfig.objects.all()}
    out = []
    for rule_id, cls in REGISTRY.items():
        if only is not None and rule_id not in only:
            continue
        cfg = configs.get(rule_id)
        if cfg is not None and not cfg.enabled:
            continue
        rule = cls()
        out.append((rule, effective_params(rule, cfg)))
    return out


def run_for_evidence(evidence, *, only: list[str] | None = None) -> DetectionRun:
    rules = enabled_rules(only)
    run = DetectionRun.objects.create(evidence=evidence, rules=[r.id for r, _ in rules])
    ctx = Context(evidence)
    produced: dict[str, tuple] = {}
    stats: dict[str, dict] = {}
    for rule, params in rules:
        t0 = time.monotonic()
        try:
            findings = list(rule.run(ctx, params))
        except Exception as exc:  # noqa: BLE001 - one broken rule must not hide the others' results
            logger.exception("rule %s failed on %s", rule.id, evidence.pk)
            stats[rule.id] = {"error": f"{type(exc).__name__}: {exc}"[:300],
                              "ms": round((time.monotonic() - t0) * 1000)}
            continue
        for f in findings:
            produced[fingerprint(rule.id, f.key)] = (rule, f)
        stats[rule.id] = {"findings": len(findings), "ms": round((time.monotonic() - t0) * 1000)}

    ran_ok = [rid for rid, s in stats.items() if "error" not in s]
    with transaction.atomic():
        existing = {d.fingerprint: d for d in
                    Detection.objects.select_for_update().filter(evidence=evidence, rule_id__in=ran_ok)}
        created, updated = [], 0
        for fp, (rule, f) in produced.items():
            values = _values(rule, f)
            det = existing.get(fp)
            if det is None:
                det = Detection(investigation_id=evidence.investigation_id, evidence=evidence, fingerprint=fp,
                                **values)
                det.save()
                created.append(det)
            else:
                for k, v in values.items():
                    setattr(det, k, v)
                det.save()
                updated += 1
        stale = [d.pk for fp, d in existing.items() if fp not in produced and d.status == TriageStatus.OPEN
                 and d.triaged_by_id is None]
        removed = Detection.objects.filter(pk__in=stale).delete()[0] if stale else 0
        apply_suppressions(Detection.objects.filter(evidence=evidence))
        run.status = "failed" if len(ran_ok) < len(stats) and not ran_ok else "succeeded"
        run.stats, run.created, run.updated, run.removed = stats, len(created), updated, removed
        run.finished_at = timezone.now()
        run.save()
        record_event(actions.DETECTIONS_RUN, target=evidence, investigation=evidence.investigation,
                     details={"run": run.pk, "rules": run.rules, "created": run.created, "updated": updated,
                              "removed": removed, "errors": [r for r, s in stats.items() if "error" in s]})
        visible = Detection.objects.filter(pk__in=[d.pk for d in created], suppressed=False)
        _notify(evidence, list(visible))
    return run


def _values(rule, f) -> dict:
    return {
        "rule_id": rule.id, "source": rule.source, "title": f.title[:255], "severity": f.severity,
        "severity_rank": SEVERITY_RANK[f.severity], "confidence": max(0, min(100, int(f.confidence))),
        "techniques": f.techniques if f.techniques is not None else list(rule.techniques),
        "explanation": f.explanation, "recommendations": f.recommendations or list(rule.recommendations),
        "src_ip": f.src_ip, "dst_ip": f.dst_ip, "entities": _jsonable(f.entities), "metrics": _jsonable(f.metrics),
        "first_seen": f.first_seen, "last_seen": f.last_seen, "event_count": f.event_count,
        "uids": [u for u in f.uids if u][:500], "pivot": _jsonable(f.pivot),
    }


def _default(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    return str(value)


def _jsonable(value):
    return json.loads(json.dumps(value, default=_default))


def apply_suppressions(queryset) -> int:
    """Mark detections suppressed by an active matching entry, and un-suppress the rest."""
    active = list(Suppression.objects.active())
    changed = 0
    for det in queryset.select_related(None):
        match = next((s for s in active if s.matches(det)), None)
        if (match is None) != (not det.suppressed) or (match and det.suppression_id != match.pk):
            Detection.objects.filter(pk=det.pk).update(suppressed=match is not None,
                                                       suppression=match)
            changed += 1
    return changed


def _notify(evidence, created: list[Detection]) -> None:
    from django.apps import apps

    serious = [d for d in created if d.severity in ("high", "critical")]
    if not serious or not apps.is_installed("apps.notifications"):
        return
    from apps.notifications.services import notify_investigation

    worst = max(serious, key=lambda d: d.severity_rank)
    notify_investigation(
        evidence.investigation, kind="detections.new", severity=worst.severity,
        title=f"{len(serious)} new high-severity detection(s) in {evidence.display_name}",
        body="; ".join(d.title for d in serious[:5]),
        link=f"/detections?investigation={evidence.investigation_id}",
    )
