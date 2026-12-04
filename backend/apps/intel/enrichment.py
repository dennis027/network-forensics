"""External reputation lookups. One provider, done carefully: AbuseIPDB (IP reputation).

Rules that keep this safe for an investigation:
- it is off unless ``ABUSEIPDB_API_KEY`` is set, and only an analyst's click triggers it;
- only globally routable IPs are sent (never internal or documentation addresses);
- answers are cached for ``ENRICHMENT_TTL_HOURS`` and a daily request budget is enforced;
- calls go through ``ENRICHMENT_PROXY`` when set (the workers have no direct egress).
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

PROVIDER = "abuseipdb"
ENDPOINT = "https://api.abuseipdb.com/api/v2/check"


class EnrichmentError(Exception):
    pass


def configured() -> bool:
    return bool(settings.ABUSEIPDB_API_KEY)


def eligible(type_: str, value: str) -> str | None:
    """None if the value may be sent; otherwise the reason it may not."""
    if type_ != "ip":
        return "Only IP addresses can be enriched (AbuseIPDB)."
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "Not an IP address."
    if not addr.is_global:
        return "Not a public address: internal, reserved and documentation ranges are never sent to a third party."
    return None


def _budget_ok() -> bool:
    key = f"enrich:{PROVIDER}:{timezone.now():%Y%m%d}"
    cache.add(key, 0, timeout=26 * 3600)
    try:
        used = cache.incr(key)
    except ValueError:
        cache.set(key, 1, timeout=26 * 3600)
        used = 1
    return used <= settings.ABUSEIPDB_DAILY_LIMIT


def _opener():
    handlers = []
    if settings.ENRICHMENT_PROXY:
        handlers.append(urllib.request.ProxyHandler({"https": settings.ENRICHMENT_PROXY}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def fetch_abuseipdb(ip: str) -> tuple[dict, dict]:
    """Return (summary, raw data). Raises EnrichmentError with a message safe to show."""
    if not configured():
        raise EnrichmentError("AbuseIPDB is not configured (ABUSEIPDB_API_KEY).")
    if not _budget_ok():
        raise EnrichmentError("Daily AbuseIPDB request budget reached; try again tomorrow.")
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(f"{ENDPOINT}?{query}", headers={  # noqa: S310 - fixed https endpoint
        "Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json", "User-Agent": "tracehound-enrichment"})
    try:
        with _opener().open(req, timeout=settings.ENRICHMENT_TIMEOUT) as resp:
            body = json.loads(resp.read(1_000_000))
    except urllib.error.HTTPError as exc:
        raise EnrichmentError(f"AbuseIPDB returned HTTP {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise EnrichmentError(f"Could not reach AbuseIPDB ({getattr(exc, 'reason', exc)}). "
                              "Check ENRICHMENT_PROXY and the worker's egress.") from None
    except ValueError:
        raise EnrichmentError("AbuseIPDB returned an unreadable answer.") from None
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict):
        raise EnrichmentError("AbuseIPDB returned no data.")
    summary = {
        "score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "distinct_users": data.get("numDistinctUsers"),
        "last_reported": data.get("lastReportedAt"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "usage_type": data.get("usageType"),
        "is_tor": data.get("isTor"),
        "whitelisted": data.get("isWhitelisted"),
        "link": f"https://www.abuseipdb.com/check/{ip}",
    }
    return summary, data
