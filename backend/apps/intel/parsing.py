"""Recognise, refang and normalise indicator values (one per line, as analysts paste them)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

HEX = re.compile(r"^[0-9a-f]+$")
DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")


class InvalidIndicator(ValueError):
    pass


def refang(value: str) -> str:
    v = value.strip().strip('"').strip("'")
    v = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://"),
                 ("[at]", "@")):
        v = v.replace(a, b)
    return v.strip()


def normalise(value: str, type_hint: str | None = None) -> tuple[str, str]:
    """Return (type, canonical value) or raise InvalidIndicator."""
    v = refang(value)
    if not v:
        raise InvalidIndicator("empty value")
    lower = v.lower()
    candidates = [type_hint] if type_hint else ["ip", "cidr", "sha256", "sha1", "md5", "url", "domain"]
    for t in candidates:
        try:
            if t == "ip" and "/" not in v:
                return "ip", str(ipaddress.ip_address(v))
            if t == "cidr" and "/" in v:
                net = ipaddress.ip_network(v, strict=False)
                if net.prefixlen < (8 if net.version == 4 else 32):
                    raise InvalidIndicator("network is too broad")
                return "cidr", str(net)
        except ValueError:
            continue
        if t in ("md5", "sha1", "sha256") and HEX.match(lower) and len(lower) == {"md5": 32, "sha1": 40,
                                                                                  "sha256": 64}[t]:
            return t, lower
        if t == "url" and re.match(r"^https?://", lower):
            parts = urlsplit(v)
            if not parts.hostname:
                raise InvalidIndicator("URL has no host")
            path = parts.path or "/"
            query = f"?{parts.query}" if parts.query else ""
            port = f":{parts.port}" if parts.port else ""
            return "url", f"{parts.scheme.lower()}://{parts.hostname.lower()}{port}{path}{query}"
        if t == "domain":
            d = lower.rstrip(".")
            if d.startswith("*."):
                d = d[2:]
            if DOMAIN.match(d):
                return "domain", d
    raise InvalidIndicator(f"'{value[:80]}' is not a recognised IP, CIDR, domain, URL or hash")


def parse_lines(text: str, limit: int = 10_000) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Parse ``value[,description]`` lines. Returns ([(type, value, description)], [errors])."""
    out, errors, seen = [], [], set()
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        value, _, desc = line.partition(",")
        try:
            t, v = normalise(value)
        except InvalidIndicator as exc:
            if len(errors) < 50:
                errors.append(f"line {lineno}: {exc}")
            continue
        if (t, v) in seen:
            continue
        seen.add((t, v))
        out.append((t, v, desc.strip()[:500]))
        if len(out) >= limit:
            errors.append(f"stopped after {limit} indicators")
            break
    return out, errors
