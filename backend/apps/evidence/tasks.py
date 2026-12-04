from celery import shared_task

from apps.accounts.models import User

from . import services
from .models import Evidence


@shared_task(name="evidence.verify_integrity")
def verify_integrity(evidence_id: str, actor_id: int | None = None) -> str:
    evidence = Evidence.objects.select_related("investigation").get(pk=evidence_id)
    actor = User.objects.filter(pk=actor_id).first() if actor_id else None
    return services.verify_integrity(evidence, actor=actor).integrity_status
