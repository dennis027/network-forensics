from celery import shared_task


@shared_task(name="detections.run", acks_late=True)
def run_detections(evidence_id: str, only: list[str] | None = None) -> dict:
    from apps.evidence.models import Evidence

    from . import engine

    evidence = Evidence.objects.select_related("investigation").get(pk=evidence_id)
    run = engine.run_for_evidence(evidence, only=only)
    return {"run": run.pk, "created": run.created, "updated": run.updated, "removed": run.removed}
