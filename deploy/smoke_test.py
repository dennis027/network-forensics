#!/usr/bin/env python3
"""End-to-end check of a hosted Tracehound API (stdlib only).

    python3 deploy/smoke_test.py https://network-forensics.onrender.com
    python3 deploy/smoke_test.py http://localhost:10000 --origin https://dennis027.github.io

Signs in to the public demo account with a token, waits for the guided demo capture to be
analysed by the real Zeek/Suricata in the container, and checks the results: telemetry,
detections, and the CORS answer the GitHub Pages site depends on. Exits non-zero on failure.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

# Ground truth of the shipped lab capture (backend/apps/analysis/lab/generator.py).
EXPECT_RULES = {"port_scan", "beaconing", "dns_tunnel", "dga", "data_exfiltration", "long_connection",
                "brute_force", "suspicious_tls", "executable_download", "suricata", "ioc_match"}


def call(base, path, *, method="GET", body=None, token=None, headers=None, timeout=60):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Accept", "application/json")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:  # noqa: S310 - operator-supplied URL
            raw = res.read()
            return res.status, dict(res.headers), (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            data = json.loads(raw)
        except ValueError:
            data = raw[:200]
        return e.code, dict(e.headers), data


def step(msg):
    print(f"• {msg}", flush=True)


def fail(msg):
    print(f"✗ {msg}", file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--username", default="analyst")
    ap.add_argument("--password", default=os.environ.get("DEMO_PASSWORD", "explore-the-capture"))
    ap.add_argument("--origin", default="https://dennis027.github.io")
    ap.add_argument("--wait", type=int, default=900, help="seconds to wait for start-up and analysis")
    a = ap.parse_args()
    base = a.base.rstrip("/")
    deadline = time.monotonic() + a.wait

    step("waiting for /api/health/ (a sleeping free instance takes ~1 min to wake)")
    while True:
        try:
            status, _, data = call(base, "/api/health/", timeout=30)
            if status == 200:
                break
        except OSError:
            pass
        if time.monotonic() > deadline:
            fail("API never became healthy")
        time.sleep(5)
    print(f"  {data}")

    step(f"CORS preflight from {a.origin}")
    status, headers, _ = call(base, "/api/auth/login/", method="OPTIONS", headers={
        "Origin": a.origin, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type"})
    allowed = {k.lower(): v for k, v in headers.items()}.get("access-control-allow-origin")
    if allowed != a.origin:
        fail(f"preflight did not allow {a.origin} (status {status}, allow-origin {allowed!r})")

    step(f"token sign-in as {a.username}")
    status, headers, me = call(base, "/api/auth/login/", method="POST",
                               body={"username": a.username, "password": a.password}, headers={"Origin": a.origin})
    if status != 200 or not (me or {}).get("token", "").startswith("ths_"):
        fail(f"sign-in failed: {status} {me}")
    if any(k.lower() == "set-cookie" and "sessionid" in v for k, v in headers.items()):
        fail("token mode must not set a session cookie")
    token = me["token"]

    step("finding the guided demo case")
    status, _, page = call(base, "/api/investigations/?search=Lab", token=token)
    cases = [c for c in (page or {}).get("results", []) if c["title"].startswith("Lab:")]
    if not cases:
        fail(f"demo case not found ({status} {page})")
    case = cases[0]
    print(f"  {case['case_number']}: {case['title']}")

    step("waiting for analysis of the demo capture (real Zeek + Suricata)")
    while True:
        _, _, evidence = call(base, f"/api/investigations/{case['id']}/evidence/", token=token)
        items = evidence["results"] if isinstance(evidence, dict) else evidence
        job = (items[0].get("analysis") if items else None) or {}
        if job.get("status") == "succeeded":
            break
        if job.get("status") == "failed":
            fail(f"analysis failed: {job.get('error')}")
        if time.monotonic() > deadline:
            fail(f"analysis did not finish in time: {job}")
        time.sleep(10)
    ev = items[0]
    print(f"  {ev['display_name']}: integrity {ev['integrity_status']}")

    step("telemetry")
    _, _, summary = call(base, f"/api/telemetry/summary/?evidence={ev['id']}", token=token)
    counts = (summary or {}).get("counts", {})
    print(f"  {counts}")
    if not counts.get("connections"):
        fail("no connections loaded")

    step("detections (they run after analysis)")
    while True:
        _, _, dets = call(base, f"/api/detections/?investigation={case['id']}&page_size=200", token=token)
        rules = {d["rule_id"] for d in (dets or {}).get("results", [])}
        if EXPECT_RULES <= rules:
            break
        if time.monotonic() > deadline:
            fail(f"expected detections {sorted(EXPECT_RULES - rules)} missing; got {sorted(rules)}")
        time.sleep(10)
    print(f"  {dets['count']} detections, rules: {', '.join(sorted(rules))}")

    step("sign-out revokes the token")
    call(base, "/api/auth/logout/", method="POST", token=token)
    status, _, _ = call(base, "/api/auth/me/", token=token)
    if status != 401:
        fail(f"token still valid after logout ({status})")
    print("✓ hosted API works end to end")


if __name__ == "__main__":
    main()
