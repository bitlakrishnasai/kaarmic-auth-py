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

"""
kaarmic_auth package — Python version of Kaarmic.Auth
"""

from .models import (
    AuthenticationContext,
    AccessTokenEntry,
    RefreshTokenEntry,
    UserSessionIndex,
    UserSessionIndexEntry,
    TokenResult,
    TokenPair,
    TokenValidationResult,
    RevocationReason,
)
from .abstractions import (
    IAccessTokenStore,
    IRefreshTokenStore,
    IUserSessionIndexStore,
    ITokenCryptoService,
    ITokenValidationService,
    ILoginService,
)
from .crypto import TokenCryptoService
from .validation import TokenValidationService
from .login import LoginService
from .stores import (
    MemoryAccessTokenStore,
    MemoryUserSessionIndexStore,
    MongoRefreshTokenStore,
    MongoUserSessionIndexStore,
)
from .flask_ext import KaarmicAuth, login_required, current_context, current_user

# Optional Django Integration
django_available = False
try:
    from .django_ext import (
        KaarmicAuthMiddleware,
        login_required as django_login_required,
        current_context as django_current_context,
        current_user as django_current_user,
    )
    django_available = True
except ImportError:
    pass

__all__ = [
    "AuthenticationContext",
    "AccessTokenEntry",
    "RefreshTokenEntry",
    "UserSessionIndex",
    "UserSessionIndexEntry",
    "TokenResult",
    "TokenPair",
    "TokenValidationResult",
    "RevocationReason",
    "IAccessTokenStore",
    "IRefreshTokenStore",
    "IUserSessionIndexStore",
    "ITokenCryptoService",
    "ITokenValidationService",
    "ILoginService",
    "TokenCryptoService",
    "TokenValidationService",
    "LoginService",
    "MemoryAccessTokenStore",
    "MemoryUserSessionIndexStore",
    "MongoRefreshTokenStore",
    "MongoUserSessionIndexStore",
    "KaarmicAuth",
    "login_required",
    "current_context",
    "current_user",
]

if django_available:
    __all__.extend([
        "KaarmicAuthMiddleware",
        "django_login_required",
        "django_current_context",
        "django_current_user",
    ])
