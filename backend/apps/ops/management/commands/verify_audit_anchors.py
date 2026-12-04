from django.core.management.base import BaseCommand, CommandError

from apps.ops.anchoring import verify_anchor_file


class Command(BaseCommand):
    help = "Check an anchor file against the audit chain. Exit status 1 on any mismatch."

    def add_arguments(self, parser):
        parser.add_argument("anchor_file")

    def handle(self, *args, anchor_file, **opts):
        with open(anchor_file, encoding="utf-8") as fh:
            checks, chain = verify_anchor_file(fh)
        failures = [c for c in checks if not c.ok]
        for c in failures:
            self.stderr.write(f"line {c.line} (event {c.event_id}): {c.reason}")
        status = "valid" if chain.valid else f"BROKEN at event {chain.first_invalid_id}: {chain.reason}"
        self.stdout.write(f"{len(checks)} anchors checked, {len(failures)} failed; chain {status} "
                          f"({chain.events_checked} events)")
        if failures or not chain.valid:
            raise CommandError("audit anchors do not match the chain")
