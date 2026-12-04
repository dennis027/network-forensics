from django.conf import settings


def client_ip(request) -> str | None:
    """Client IP as seen by the proxy in front of Django.

    Docker Compose: nginx sets X-Real-IP and overwrites any value the client sent.
    Hosted (Render): no nginx; X-Real-IP would be client-controlled, so read the address the
    platform's proxies appended to X-Forwarded-For instead (TRUSTED_PROXY_COUNT entries from
    the right). The leftmost entries are whatever the client sent and are never trusted.
    """
    if request is None:
        return None
    hops = settings.TRUSTED_PROXY_COUNT
    if hops:
        chain = [p.strip() for p in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if p.strip()]
        return chain[-hops] if len(chain) >= hops else request.META.get("REMOTE_ADDR")
    return request.META.get("HTTP_X_REAL_IP") or request.META.get("REMOTE_ADDR")


def user_agent(request) -> str:
    if request is None:
        return ""
    return request.META.get("HTTP_USER_AGENT", "")[:512]
