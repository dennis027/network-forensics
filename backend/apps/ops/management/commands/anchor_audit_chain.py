import json
import sys

from django.core.management.base import BaseCommand

from apps.ops.anchoring import make_anchor


class Command(BaseCommand):
    help = ("Print (or append to --output) the current audit chain head as one JSON line. "
            "Ship it somewhere the database cannot write to, e.g. from cron.")

    def add_arguments(self, parser):
        parser.add_argument("--output", help="Append the anchor line to this file instead of stdout.")

    def handle(self, *args, output, **opts):
        line = json.dumps(make_anchor(), sort_keys=True)
        if output:
            with open(output, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            self.stderr.write(f"anchor appended to {output}")
        else:
            sys.stdout.write(line + "\n")
