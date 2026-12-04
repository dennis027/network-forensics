from .base import Context, Param, Rule


class IndicatorMatch(Rule):
    id = "ioc_match"
    name = "Threat-intelligence indicator match"
    description = ("Telemetry contains a known-bad indicator (IP, CIDR, domain, URL or file hash) from the "
                   "indicator library, global or scoped to this investigation.")
    techniques = []
    severity = "high"
    source = "intel"
    params = {"match_dns_answers": Param(True, "Also match IP indicators in DNS answers (not only in connections).")}
    limitations = "Only as good as the indicators loaded; indicators age quickly (IPs especially)."
    recommendations = [
        "Check the indicator's source and age before acting; shared hosting IPs cause false positives.",
        "Pivot to every host that touched the indicator and scope the incident.",
    ]

    def run(self, ctx: Context, p: dict):
        from apps.intel.matching import findings_for_evidence

        yield from findings_for_evidence(ctx, match_dns_answers=p["match_dns_answers"])
