from celery import shared_task
from django.utils import timezone


@shared_task(name="intel.retro_hunt")
def retro_hunt(indicator_ids: list[int]) -> int:
    """Match new or changed indicators against every capture already analysed."""
    from apps.detections.services import queue_detection_run

    from .matching import evidence_to_rescan
    from .models import Indicator

    indicators = list(Indicator.objects.filter(pk__in=indicator_ids))
    if not indicators:
        return 0
    targets = evidence_to_rescan(indicators)
    for ev in targets.values():
        queue_detection_run(ev, ["ioc_match"])
    return len(targets)


@shared_task(name="intel.enrich")
def enrich(enrichment_id: int) -> str:
    from . import enrichment
    from .models import Enrichment

    row = Enrichment.objects.get(pk=enrichment_id)
    try:
        summary, data = enrichment.fetch_abuseipdb(row.value)
    except enrichment.EnrichmentError as exc:
        Enrichment.objects.filter(pk=row.pk).update(status="error", error=str(exc)[:500])
        return "error"
    Enrichment.objects.filter(pk=row.pk).update(status="ok", summary=summary, data=data, error="",
                                                fetched_at=timezone.now())
    return "ok"
