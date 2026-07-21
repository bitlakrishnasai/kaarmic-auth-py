# Copyright 2026 Krishna (Kaarmic Labs) - https://kaarmiclabs.com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from functools import wraps
from django.conf import settings
from django.http import JsonResponse, HttpResponseRedirect
from typing import Optional, Callable
from .abstractions import ITokenValidationService, ILoginService
from .models import AuthenticationContext


class KaarmicAuthMiddleware:
    """
    Django middleware for Kaarmic.Auth.
    Extracts tokens, performs silent rotation, and attaches AuthenticationContext to request.auth_context.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        validation_service = getattr(settings, "KAARMIC_AUTH_VALIDATION_SERVICE", None)
        login_service = getattr(settings, "KAARMIC_AUTH_LOGIN_SERVICE", None)
        # Transport toggles (Both default to True out of the box. Set setting to False to disable that check.)
        allow_header = getattr(settings, "KAARMIC_AUTH_ALLOW_HEADER", True)   # Default True. Set False in settings to disable Bearer header check
        allow_cookies = getattr(settings, "KAARMIC_AUTH_ALLOW_COOKIES", True)  # Default True. Set False in settings to disable access_token cookie check

        token = None
        # 1. Extract from Authorization Bearer header if enabled (default: True)
        if allow_header:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:].strip()

        # 2. Extract from access_token cookie if enabled and header was not provided (default: True)
        if not token and allow_cookies:
            if "access_token" in request.COOKIES:
                token = request.COOKIES.get("access_token")

        request.auth_context = None
        if token and validation_service:
            res = validation_service.validate_access_token(token)
            if res.is_valid and res.context:
                request.auth_context = res.context

        # Try silent refresh if context is invalid or missing
        if (not request.auth_context or not request.auth_context.is_valid) and login_service and validation_service:
            refresh_token = request.COOKIES.get("refresh_token")
            if refresh_token:
                try:
                    new_pair = login_service.refresh_token(refresh_token)
                    res = validation_service.validate_access_token(new_pair.access_token)
                    if res.is_valid and res.context:
                        request.auth_context = res.context
                        request._rotated_tokens = new_pair
                except Exception:
                    pass

        response = self.get_response(request)

        # Attach rotated tokens to response cookies if rotation occurred
        rotated = getattr(request, "_rotated_tokens", None)
        if rotated:
            response.set_cookie("access_token", rotated.access_token, httponly=True, samesite="Lax")
            response.set_cookie("refresh_token", rotated.refresh_token, httponly=True, samesite="Lax")
            response.set_cookie("user_id", rotated.user_id, samesite="Lax")

        return response


def login_required(view_func: Callable) -> Callable:
    """
    Django view decorator that protects views. If unauthenticated, APIs return 401 JSON,
    and browser pages redirect to the configured login URL.
    """
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        ctx = getattr(request, "auth_context", None)
        if not ctx or not ctx.is_valid:
            is_api = (
                request.path.startswith("/api/") or
                request.headers.get("X-Requested-With") == "XMLHttpRequest" or
                "application/json" in request.headers.get("Accept", "")
            )
            if is_api:
                return JsonResponse({"error": "Unauthorized", "message": "Authentication required."}, status=401)

            login_url = getattr(settings, "KAARMIC_AUTH_LOGIN_URL", "/login")
            return HttpResponseRedirect(login_url)

        return view_func(request, *args, **kwargs)
    return _wrapped_view


def current_context(request) -> Optional[AuthenticationContext]:
    """
    Returns the AuthenticationContext of the currently authenticated Django request, or None.
    """
    return getattr(request, "auth_context", None)


def current_user(request) -> Optional[str]:
    """
    Returns the user_id of the currently authenticated Django request, or None.
    """
    ctx = current_context(request)
    return ctx.user_id if ctx else None
