from django.core.management.base import BaseCommand

from apps.analysis.lab.generator import SCENARIOS, generate


class Command(BaseCommand):
    help = "Write a synthetic lab capture with known-bad activity (requires scapy + cryptography)."

    def add_arguments(self, parser):
        parser.add_argument("output", help="Path of the .pcap file to write")
        parser.add_argument("--scenario", action="append", choices=sorted(SCENARIOS),
                            help="Only these scenarios (repeatable). Default: all.")
        parser.add_argument("--seed", type=int, default=7)

    def handle(self, *args, output, scenario, seed, **opts):
        result = generate(output, scenario, seed)
        self.stdout.write(self.style.SUCCESS(f"Wrote {result['packets']} packets to {result['path']}"))
