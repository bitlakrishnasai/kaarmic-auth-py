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
from flask import request, g, jsonify, current_app, make_response, redirect, url_for
from typing import Optional, Callable
from .abstractions import ITokenValidationService, ILoginService
from .models import AuthenticationContext


class KaarmicAuth:
    """
    Flask extension for Kaarmic.Auth.
    """

    def __init__(
        self,
        app=None,
        validation_service: Optional[ITokenValidationService] = None,
        login_service: Optional[ILoginService] = None,
        login_url: str = "/login",
    ):
        self.validation_service = validation_service
        self.login_service = login_service
        self.login_url = login_url
        if app is not None:
            self.init_app(app, validation_service, login_service, login_url)

    def init_app(
        self,
        app,
        validation_service: Optional[ITokenValidationService] = None,
        login_service: Optional[ILoginService] = None,
        login_url: str = "/login",
    ):
        if validation_service:
            self.validation_service = validation_service
        if login_service:
            self.login_service = login_service
        if login_url:
            self.login_url = login_url

        app.extensions["kaarmic_auth"] = self

        @app.before_request
        def _extract_token_and_validate():
            g.auth_context = None
            token = None

            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:].strip()
            elif "access_token" in request.cookies:
                token = request.cookies.get("access_token")

            if token and self.validation_service:
                res = self.validation_service.validate_access_token(token)
                if res.is_valid and res.context:
                    g.auth_context = res.context


def login_required(f: Callable) -> Callable:
    """
    Decorator that protects Flask routes. If unauthenticated, APIs return 401 JSON,
    and browser pages redirect to the login URL.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        ctx: Optional[AuthenticationContext] = getattr(g, "auth_context", None)
        if not ctx or not ctx.is_valid:
            # Check if API or browser request
            if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json":
                return jsonify({"error": "Unauthorized", "message": "Authentication required."}), 401
            
            ext = current_app.extensions.get("kaarmic_auth")
            login_url = ext.login_url if ext else "/login"
            return redirect(login_url)
        
        return f(*args, **kwargs)
    return decorated_function


def current_context() -> Optional[AuthenticationContext]:
    """
    Returns the AuthenticationContext of the currently authenticated request, or None.
    """
    return getattr(g, "auth_context", None)


def current_user() -> Optional[str]:
    """
    Returns the user_id of the currently authenticated request, or None.
    """
    ctx = current_context()
    return ctx.user_id if ctx else None
