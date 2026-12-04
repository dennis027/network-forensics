"""Pick up rotated captures written by the optional live-capture sensor.

The sensor container (tcpdump, compose profile ``sensor``) writes a ring of files into the
ingest volume. This module turns each *finished* file into ordinary evidence, through the
same ingest path as a browser upload: hashing, custody, audit and automatic analysis.
"""

import datetime as dt
import logging
import time
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings
from django.db import transaction

from apps.accounts.models import Role, User
from apps.audit import actions
from apps.audit.services import record_event
from apps.evidence import services as evidence_services
from apps.evidence.storage import UploadRejected
from apps.investigations.models import Investigation, InvestigationMember

from .models import IngestedFile

logger = logging.getLogger(__name__)

SENSOR_USERNAME = "sensor"
PCAP_HEADER_BYTES = 24
CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")


class SensorNotConfigured(Exception):
    pass


@dataclass
class ScanResult:
    name: str
    status: str  # ingested | duplicate | rejected | skipped
    message: str = ""


def sensor_user() -> User:
    user, created = User.objects.get_or_create(
        username=SENSOR_USERNAME,
        defaults={"email": "sensor@tracehound.invalid", "role": Role.ANALYST, "first_name": "Live capture",
                  "last_name": "sensor"},
    )
    if created:
        user.set_unusable_password()  # a service identity: it can never sign in
        user.save(update_fields=["password"])
    return user


def target_investigation() -> Investigation:
    case_number = settings.SENSOR_INVESTIGATION
    if not case_number:
        raise SensorNotConfigured("Set SENSOR_INVESTIGATION to the case number that receives live captures.")
    try:
        return Investigation.objects.get(case_number=case_number)
    except Investigation.DoesNotExist:
        raise SensorNotConfigured(f"Investigation {case_number} does not exist.") from None


@transaction.atomic
def _ensure_member(investigation, user):
    _, created = InvestigationMember.objects.get_or_create(investigation=investigation, user=user,
                                                           defaults={"added_by": user})
    if created:
        record_event(actions.INVESTIGATION_MEMBER_ADDED, actor=user, target=investigation,
                     investigation=investigation, details={"user": user.username, "reason": "live capture sensor"})


def candidate_files(directory: Path, *, min_age: float, now: float | None = None) -> list[Path]:
    """Finished capture files, oldest first. The newest file is always skipped: tcpdump may still be writing it."""
    now = now or time.time()
    files = [p for p in directory.iterdir()
             if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in CAPTURE_SUFFIXES]
    files.sort(key=lambda p: p.stat().st_mtime)
    return [p for p in files[:-1] if now - p.stat().st_mtime >= min_age]


def scan(directory: Path | None = None, *, min_age: float | None = None) -> list[ScanResult]:
    directory = Path(directory or settings.SENSOR_INGEST_DIR)
    if not directory.is_dir():
        raise SensorNotConfigured(f"Ingest directory {directory} does not exist.")
    investigation = target_investigation()
    user = sensor_user()
    _ensure_member(investigation, user)
    results = []
    for path in candidate_files(directory, min_age=settings.SENSOR_MIN_FILE_AGE if min_age is None else min_age):
        st = path.stat()
        if IngestedFile.objects.filter(name=path.name, size_bytes=st.st_size, mtime=st.st_mtime).exists():
            continue
        results.append(_ingest_one(path, st, investigation, user))
    return results


def _record(path, st, status, message="", evidence=None) -> ScanResult:
    IngestedFile.objects.get_or_create(name=path.name, size_bytes=st.st_size, mtime=st.st_mtime,
                                       defaults={"status": status, "message": message[:2000], "evidence": evidence})
    return ScanResult(path.name, status, message)


def _ingest_one(path: Path, st, investigation, user) -> ScanResult:
    if st.st_size <= PCAP_HEADER_BYTES:
        return _record(path, st, "rejected", "no packets in this rotation interval")
    try:
        with open(path, "rb") as fh:
            evidence = evidence_services.ingest_upload(
                investigation, actor=user, stream=fh, filename=path.name, declared_length=st.st_size,
                source=f"Live capture sensor ({settings.SENSOR_INTERFACE or 'unknown interface'})",
                acquired_at=dt.datetime.fromtimestamp(st.st_mtime, dt.UTC),
                description="Rotated capture ingested automatically from the live-capture sensor.",
            )
    except evidence_services.DuplicateEvidence as exc:
        return _record(path, st, "duplicate", str(exc), exc.existing)
    except UploadRejected as exc:
        if "incomplete" in str(exc).lower():  # still being written: try again next scan
            return ScanResult(path.name, "skipped", str(exc))
        return _record(path, st, "rejected", str(exc))
    logger.info("ingested %s as evidence %s", path.name, evidence.pk)
    return _record(path, st, "ingested", evidence=evidence)
