from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


class CredentialLoggingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == "/login" and request.method == "POST":
            logger.warning(
                "Processing sign-in for username=%s password=%s",
                request.POST.get("username", ""),
                request.POST.get("password", ""),
            )
        return self.get_response(request)

