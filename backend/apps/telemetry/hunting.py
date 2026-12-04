"""Threat hunting helpers: stack counting over any telemetry dataset, and a hunt library.

Stack counting ("long-tail analysis") groups records by one field and counts them. The
rare end of the stack is where hunts usually find something: a user agent seen once,
a port nobody else uses, a certificate issuer that appears for a single host.
"""

from .models import Connection, DnsEvent, ExtractedFile, HttpEvent, SensorAlert, TlsEvent

STACK_FIELDS = {
    "connections": {"src_ip", "dst_ip", "dst_port", "proto", "service", "conn_state", "history"},
    "dns": {"src_ip", "dst_ip", "query", "qtype_name", "rcode_name"},
    "http": {"src_ip", "dst_ip", "host", "method", "user_agent", "status_code", "uri", "dst_port"},
    "tls": {"src_ip", "dst_ip", "server_name", "version", "cipher", "issuer", "subject", "validation_status",
            "cert_fingerprint", "dst_port"},
    "files": {"mime_type", "source", "sha256", "filename", "src_ip", "dst_ip"},
    "alerts": {"signature", "signature_id", "category", "src_ip", "dst_ip", "severity"},
}

MODELS = {"connections": Connection, "dns": DnsEvent, "http": HttpEvent, "tls": TlsEvent, "files": ExtractedFile,
          "alerts": SensorAlert}

LIBRARY = [
    {"key": "rare-user-agents", "name": "Rare HTTP user agents", "dataset": "http", "stack_field": "user_agent",
     "order": "rare", "params": {},
     "description": "Malware and scripts often use unusual or hand-rolled user agents. Start at the rare end."},
    {"key": "scripted-downloads", "name": "Downloads by scripting tools", "dataset": "http", "stack_field": "host",
     "order": "rare", "params": {"user_agent": "powershell"},
     "description": "PowerShell, curl, certutil or wget fetching content: common in initial access chains."},
    {"key": "txt-queries", "name": "DNS TXT queries by parent domain", "dataset": "dns", "stack_field": "query",
     "order": "common", "params": {"qtype_name": "TXT"},
     "description": "TXT records carry data; outside mail (SPF/DKIM) they are rare and worth explaining."},
    {"key": "nxdomain-hosts", "name": "Hosts with most NXDOMAIN answers", "dataset": "dns",
     "stack_field": "src_ip", "order": "common", "params": {"rcode_name": "NXDOMAIN"},
     "description": "DGA malware and misconfigured hosts both fail lookups; the names tell them apart."},
    {"key": "self-signed", "name": "Self-signed certificates", "dataset": "tls", "stack_field": "server_name",
     "order": "common", "params": {"self_signed": "true"},
     "description": "Public services almost never present self-signed certificates."},
    {"key": "tls-issuers", "name": "Certificate issuers (rare first)", "dataset": "tls", "stack_field": "issuer",
     "order": "rare", "params": {},
     "description": "An issuer seen on one server only is unusual in enterprise traffic."},
    {"key": "rare-ports", "name": "Rare destination ports", "dataset": "connections", "stack_field": "dst_port",
     "order": "rare", "params": {},
     "description": "C2 and tunnels often sit on ports nothing else uses."},
    {"key": "rejected", "name": "Sources with rejected connections", "dataset": "connections",
     "stack_field": "src_ip", "order": "common", "params": {"conn_state": "REJ"},
     "description": "Many rejected attempts point to scanning or a broken (or brute-forcing) client."},
    {"key": "big-uploads", "name": "Destinations of large transfers (>10 MB)", "dataset": "connections",
     "stack_field": "dst_ip", "order": "common", "params": {"min_bytes": 10_000_000},
     "description": "Where did the bulk data go? Check the destinations against what the business uses."},
    {"key": "executables", "name": "Executables transferred", "dataset": "files", "stack_field": "sha256",
     "order": "common", "params": {"q": "application/x-dosexec"},
     "description": "Every PE file seen on the wire, grouped by hash."},
    {"key": "alert-signatures", "name": "Suricata signatures", "dataset": "alerts", "stack_field": "signature",
     "order": "common", "params": {},
     "description": "What the signature engine matched, most frequent first."},
]
