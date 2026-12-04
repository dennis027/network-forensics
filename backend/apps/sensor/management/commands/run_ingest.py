import time

from django.core.management.base import BaseCommand, CommandError

from apps.sensor.services import SensorNotConfigured, scan


class Command(BaseCommand):
    help = "Ingest finished live-capture files into the configured investigation (loops unless --once)."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Scan once and exit.")
        parser.add_argument("--interval", type=int, default=60, help="Seconds between scans.")

    def handle(self, *args, once, interval, **opts):
        while True:
            try:
                for r in scan():
                    self.stdout.write(f"{r.status:9} {r.name} {r.message}".rstrip())
            except SensorNotConfigured as exc:
                if once:
                    raise CommandError(str(exc)) from exc
                self.stderr.write(f"sensor not configured: {exc}")
            if once:
                return
            time.sleep(interval)
