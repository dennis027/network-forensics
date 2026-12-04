from django.core.management.base import BaseCommand, CommandError

from apps.audit.services import verify_chain


class Command(BaseCommand):
    help = "Recompute the audit log hash chain and report the first broken link, if any."

    def handle(self, *args, **options):
        result = verify_chain()
        if not result.valid:
            raise CommandError(
                f"Audit chain BROKEN at event {result.first_invalid_id} "
                f"after {result.events_checked} valid events: {result.reason}"
            )
        self.stdout.write(self.style.SUCCESS(f"Audit chain intact ({result.events_checked} events)."))
