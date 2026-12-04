# Performance and load testing

## How to reproduce

```bash
docker compose -f docker-compose.yml -f compose.dev.yml --profile test run --rm test \
  python manage.py loadtest_telemetry --rows 2000000
```

The command loads N synthetic `conn` rows with `COPY` into a throwaway investigation, runs
`ANALYZE`, times each query (median of 5 runs) and **rolls everything back**. Run it against
a scratch database, not production: it needs the disk and WAL for the full load even though
nothing is kept.

## Results (2026-12-04)

Environment: PostgreSQL 16 (container limited to 2 CPU / 1 GiB), 2,000,000 connection rows,
one investigation, 2,000 internal and 20,000 external hosts over 24 h.

The synthetic data is a **worst case for aggregation**. 1.93 M of the 2 M rows are distinct
source/destination pairs. Real traffic repeats pairs heavily, so real aggregations are faster.

| Query | `work_mem` 4 MB (PG default) | 64 MB |
|---|---:|---:|
| Explorer: first page, ordered by time | 2.3 ms | — |
| Explorer: page 200 (`OFFSET 10000`) | 3.0 ms | — |
| Filter: `src_ip <<= '10.1.7.0/24'` | 2.2 ms | — |
| Filter: `dst_ip =` | 0.7 ms | — |
| Filter: 10-minute time window | 1.0 ms | — |
| Exact `count(*)` for the investigation | 455 ms | — |
| Filter: `dst_port = 3389`, count | 210 ms | — |
| Top 20 talkers by bytes | 413 ms | — |
| Connections per minute (`date_bin`) | 772 ms | — |
| Host-graph edges (`GROUP BY src_ip, dst_ip`) | 5,690 ms | 2,706 ms |
| Port-scan rule, `count(DISTINCT (dst_ip, dst_port))` | 10,032 ms | 8,711 ms |
| Port-scan rule, `DISTINCT` subquery then `count(*)` | 4,406 ms | 3,357 ms |

Load throughput was 35–39 k rows/s through `COPY` from one Python process. Table plus indexes
come to about 0.73 GB per 2 M rows.

## Conclusions and actions taken

1. **Interactive explorer queries are not a bottleneck.** The `(investigation, ts)` and
   `(evidence, ts)` B-tree indexes and the `inet` columns keep paging and filtering at a few
   milliseconds, even deep into the result set. PostgreSQL stays the right choice;
   OpenSearch is not needed at this scale (see ARCHITECTURE §2).
2. **Exact counts are the slowest interactive call** (about 0.5 s at 2 M rows). The UI should
   show an estimate or cap counts for very large result sets.
3. **Large aggregations spill to disk at the 4 MB default `work_mem`.** `DB_WORK_MEM` now
   sets it per connection. It defaults to 16 MB because web workers hold many connections.
   The analysis worker, which runs the heavy aggregations, is set to 64 MB.
4. **The port-scan rule uses the `DISTINCT`-subquery form.** It is 2.3× faster with
   identical results.
5. **Host-graph edges are computed once per evidence at the end of analysis**, not on every
   page view.

## Sizing guide (from the numbers above)

| Captures per case | Approx. conn rows | DB disk (telemetry) | Detection pass |
|---|---|---|---|
| 1 GB | 0.5–2 M | 0.2–0.7 GB | seconds |
| 10 GB | 5–20 M | 2–7 GB | about a minute; give PostgreSQL ≥ 4 GiB RAM |

Raise the PostgreSQL container's memory limit (1 GiB in `docker-compose.yml`) before cases
regularly exceed 10 M rows.
