from rest_framework.throttling import ScopedRateThrottle


class JobCreateThrottle(ScopedRateThrottle):
    """Rate-limit only requests that start background work (POST), per user.

    Reads stay unthrottled: the UI polls queued jobs with GET.
    """

    def allow_request(self, request, view):
        if request.method != "POST":
            return True
        return super().allow_request(request, view)
