"""Measure query latency on realistic connection volumes.

Loads N synthetic conn rows with COPY into a throwaway investigation, ANALYZEs, then
times the queries the explorers and detections depend on. Everything runs in one
transaction that is rolled back, so nothing is left behind (pass --keep to keep it).

    python manage.py loadtest_telemetry --rows 2000000
"""

import datetime as dt
import random
import statistics
import time
import uuid

from django.core.management.base import BaseCommand
from django.db import connection, transaction

from apps.accounts.models import User
from apps.evidence.models import Evidence
from apps.investigations.models import Investigation
from apps.telemetry.models import Connection

QUERIES = {
    "explorer: first page by time": (
        "SELECT * FROM {t} WHERE investigation_id = %(inv)s ORDER BY ts LIMIT 50"),
    "explorer: page 200 by time": (
        "SELECT * FROM {t} WHERE investigation_id = %(inv)s ORDER BY ts LIMIT 50 OFFSET 10000"),
    "explorer: exact count": (
        "SELECT count(*) FROM {t} WHERE investigation_id = %(inv)s"),
    "filter: src_ip in /24 (CIDR)": (
        "SELECT * FROM {t} WHERE investigation_id = %(inv)s AND src_ip <<= '10.1.7.0/24' ORDER BY ts LIMIT 50"),
    "filter: dst_ip exact": (
        "SELECT * FROM {t} WHERE investigation_id = %(inv)s AND dst_ip = '203.0.113.9' ORDER BY ts LIMIT 50"),
    "filter: dst_port 3389 count": (
        "SELECT count(*) FROM {t} WHERE investigation_id = %(inv)s AND dst_port = 3389"),
    "filter: 10-minute time window": (
        "SELECT * FROM {t} WHERE investigation_id = %(inv)s AND ts >= %(t0)s AND ts < %(t1)s ORDER BY ts LIMIT 50"),
    "aggregate: top 20 talkers by bytes": (
        "SELECT src_ip, sum(coalesce(orig_bytes,0)+coalesce(resp_bytes,0)) b FROM {t} "
        "WHERE investigation_id = %(inv)s GROUP BY src_ip ORDER BY b DESC LIMIT 20"),
    "aggregate: distinct dst ports per src (scan rule)": (
        "SELECT src_ip, count(DISTINCT (dst_ip, dst_port)) n FROM {t} WHERE evidence_id = %(ev)s "
        "GROUP BY src_ip HAVING count(DISTINCT (dst_ip, dst_port)) > 100"),
    "aggregate: host graph edges": (
        "SELECT src_ip, dst_ip, count(*), sum(coalesce(orig_bytes,0)) FROM {t} "
        "WHERE investigation_id = %(inv)s GROUP BY src_ip, dst_ip ORDER BY count(*) DESC LIMIT 500"),
    "aggregate: connections per minute": (
        "SELECT date_bin('1 minute', ts, %(t0)s) m, count(*) FROM {t} WHERE investigation_id = %(inv)s "
        "GROUP BY m ORDER BY m"),
}


class Rollback(Exception):
    pass


class Command(BaseCommand):
    help = "Load N synthetic connections and time the queries the UI and detections rely on."

    def add_arguments(self, parser):
        parser.add_argument("--rows", type=int, default=1_000_000)
        parser.add_argument("--repeat", type=int, default=5)
        parser.add_argument("--keep", action="store_true", help="Commit the synthetic data instead of rolling back.")
        parser.add_argument("--seed", type=int, default=1)

    def handle(self, *args, rows, repeat, keep, seed, **opts):
        try:
            with transaction.atomic():
                self._run(rows, repeat, seed)
                if not keep:
                    raise Rollback
        except Rollback:
            self.stdout.write("Rolled back: no load-test data was kept.")

    def _run(self, rows, repeat, seed):
        rng = random.Random(seed)  # noqa: S311 - synthetic test data, not security
        user = User.objects.filter(is_active=True).order_by("id").first()
        if user is None:
            raise SystemExit("Create at least one user first.")
        inv = Investigation.objects.create(case_number=f"LOADTEST-{uuid.uuid4().hex[:8]}", title="Load test",
                                           created_by=user, lead=user)
        ev = Evidence.objects.create(
            investigation=inv, display_name="synthetic.pcap", file_format="pcap", size_bytes=0, md5="0" * 32,
            sha1="0" * 40, sha256=uuid.uuid4().hex * 2, storage_path=f"loadtest/{uuid.uuid4()}", uploaded_by=user,
        )
        t0 = dt.datetime(2026, 11, 20, tzinfo=dt.UTC)

        started = time.monotonic()
        self._load(rows, inv.pk, ev.pk, t0, rng)
        load_s = time.monotonic() - started
        with connection.cursor() as cur:
            cur.execute(f"ANALYZE {Connection._meta.db_table}")  # noqa: S608 - fixed identifier
            cur.execute("SELECT pg_size_pretty(pg_total_relation_size(%s))", [Connection._meta.db_table])
            size = cur.fetchone()[0]
        self.stdout.write(f"Loaded {rows:,} rows in {load_s:.1f} s ({rows / load_s:,.0f} rows/s); "
                          f"table + indexes now {size}.")
        self.stdout.write(f"Median of {repeat} runs (ms):")
        params = {"inv": inv.pk, "ev": ev.pk, "t0": t0 + dt.timedelta(hours=9),
                  "t1": t0 + dt.timedelta(hours=9, minutes=10)}
        for label, sql in QUERIES.items():
            timings = []
            with connection.cursor() as cur:
                for _ in range(repeat):
                    q0 = time.perf_counter()
                    cur.execute(sql.format(t=Connection._meta.db_table), params)
                    cur.fetchall()
                    timings.append((time.perf_counter() - q0) * 1000)
            self.stdout.write(f"  {statistics.median(timings):9.1f}  {label}")

    def _load(self, rows, inv_id, ev_id, t0, rng):
        internal = [f"10.1.{i // 250}.{i % 250 + 1}" for i in range(2000)]
        external = [f"203.0.{i // 250}.{i % 250 + 1}" for i in range(4000)] + \
                   [f"198.51.{i // 250}.{i % 250 + 1}" for i in range(16000)]
        ports = [443] * 50 + [80] * 15 + [53] * 15 + [22, 3389, 445, 8080, 25, 123] * 3
        cols = ["investigation_id", "evidence_id", "ts", "uid", "src_ip", "src_port", "dst_ip", "dst_port", "proto",
                "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "history", "missed_bytes",
                "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes", "local_orig", "local_resp"]
        span = 86400.0
        table = connection.ops.quote_name(Connection._meta.db_table)
        with connection.cursor() as cur:
            with cur.cursor.copy(f"COPY {table} ({', '.join(cols)}) FROM STDIN") as copy:  # noqa: S608
                for i in range(rows):
                    port = rng.choice(ports)
                    ob, rb = int(rng.lognormvariate(6, 2)), int(rng.lognormvariate(8, 2.5))
                    copy.write_row((
                        inv_id, ev_id, t0 + dt.timedelta(seconds=span * i / rows), f"C{i:x}",
                        rng.choice(internal), rng.randint(1024, 65535),
                        rng.choice(external) if rng.random() < 0.7 else rng.choice(internal), port,
                        "udp" if port in (53, 123) else "tcp", "", rng.random() * 30, ob, rb, "SF", "ShADadFf", 0,
                        ob // 500 + 1, rb // 500 + 1, ob + 40, rb + 40, True, False,
                    ))
