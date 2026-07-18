import pytest
from datetime import datetime, timezone, timedelta
from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.test import RequestFactory

# Configure Django settings if not already configured
if not settings.configured:
    settings.configure(
        SECRET_KEY="test-secret-key-for-django-adapter",
        ALLOWED_HOSTS=["*"],
        KAARMIC_AUTH_LOGIN_URL="/login",
    )

import django
django.setup()

from kaarmic_auth import (
    TokenCryptoService,
    TokenValidationService,
    LoginService,
    AuthenticationContext,
    MemoryAccessTokenStore,
    MongoRefreshTokenStore,
    MemoryUserSessionIndexStore,
)
from kaarmic_auth.django_ext import (
    KaarmicAuthMiddleware,
    login_required,
    current_context,
    current_user,
)


class DummyUpdateResult:
    def __init__(self, modified_count):
        self.modified_count = modified_count


class DummyMongoCol:
    def __init__(self):
        self._store = {}

    def create_index(self, *args, **kwargs):
        pass

    def replace_one(self, filter_query, doc, upsert=False):
        self._store[filter_query["token_hash"]] = doc

    def find_one(self, filter_query):
        return self._store.get(filter_query.get("token_hash"))

    def update_one(self, filter_query, update_op):
        token_hash = filter_query.get("token_hash")
        doc = self._store.get(token_hash)
        if doc:
            if "version" in filter_query:
                # check if versions match
                if doc.get("version") != filter_query["version"]:
                    return DummyUpdateResult(modified_count=0)
            set_fields = update_op.get("$set", {})
            for k, v in set_fields.items():
                doc[k] = v
            return DummyUpdateResult(modified_count=1)
        return DummyUpdateResult(modified_count=0)


def test_django_middleware_and_decorator():
    access_store = MemoryAccessTokenStore()
    refresh_store = MongoRefreshTokenStore(DummyMongoCol())
    session_index_store = MemoryUserSessionIndexStore()
    crypto = TokenCryptoService()
    validation = TokenValidationService(access_store, crypto)
    login_srv = LoginService(
        access_token_store=access_store,
        refresh_token_store=refresh_store,
        session_index_store=session_index_store,
        crypto_service=crypto,
    )

    # Set services globally in Django settings so the middleware finds them
    settings.KAARMIC_AUTH_VALIDATION_SERVICE = validation
    settings.KAARMIC_AUTH_LOGIN_SERVICE = login_srv

    factory = RequestFactory()

    # 1. Test unauthenticated request
    req = factory.get("/dashboard")

    def dummy_view(request):
        return HttpResponse("OK")

    middleware = KaarmicAuthMiddleware(dummy_view)
    res = middleware(req)
    assert res.status_code == 200
    assert req.auth_context is None

    # Test protected view via decorator redirects to /login
    protected_view = login_required(dummy_view)
    res_protected = protected_view(req)
    assert res_protected.status_code == 302
    assert res_protected.url == "/login"

    # Test protected API view (path starts with /api/) returns 401
    req_api = factory.get("/api/dashboard")
    res_api_protected = protected_view(req_api)
    assert res_api_protected.status_code == 401

    # 2. Test authenticated request with access token in cookie
    ctx = AuthenticationContext(user_id="user_django_123")
    pair = login_srv.issue_tokens(ctx)

    req_auth = factory.get("/dashboard")
    req_auth.COOKIES["access_token"] = pair.access_token

    res_auth = middleware(req_auth)
    assert res_auth.status_code == 200
    assert req_auth.auth_context is not None
    assert req_auth.auth_context.user_id == "user_django_123"
    assert current_user(req_auth) == "user_django_123"
    assert current_context(req_auth) == req_auth.auth_context

    # 3. Test silent rotation/refresh
    # Manually expire the access token in store to force refresh
    access_entry = access_store.get_by_hash(crypto.compute_hash(pair.access_token))
    access_entry.expires_utc = datetime.now(timezone.utc) - timedelta(minutes=5)

    req_rot = factory.get("/dashboard")
    req_rot.COOKIES["access_token"] = pair.access_token
    req_rot.COOKIES["refresh_token"] = pair.refresh_token

    res_rot = middleware(req_rot)
    # The middleware should detect the expired access token, call refresh_token,
    # and successfully set the new token context.
    assert req_rot.auth_context is not None
    assert req_rot.auth_context.user_id == "user_django_123"

    # Verify new cookies are attached to response
    assert "access_token" in res_rot.cookies
    assert "refresh_token" in res_rot.cookies
    assert "user_id" in res_rot.cookies
