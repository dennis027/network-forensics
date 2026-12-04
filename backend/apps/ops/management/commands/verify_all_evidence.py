from django.core.management.base import BaseCommand, CommandError

from apps.evidence.models import Evidence
from apps.evidence.services import verify_integrity


class Command(BaseCommand):
    help = ("Re-hash every evidence file against its acquisition hashes (each check is custody-logged). "
            "Run after a restore or on a schedule. Exit status 1 if anything is missing or altered.")

    def handle(self, *args, **opts):
        bad = []
        total = 0
        for ev in Evidence.objects.select_related("investigation").order_by("uploaded_at").iterator():
            total += 1
            result = verify_integrity(ev).integrity_status
            if result != "verified":
                bad.append(ev)
                self.stderr.write(f"{result.upper():8} {ev.investigation.case_number} {ev.display_name} {ev.sha256}")
        self.stdout.write(f"{total} evidence files checked, {len(bad)} failed.")
        if bad:
            raise CommandError("evidence integrity check failed")
