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

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Dict, Any, Optional, List


class RevocationReason(IntEnum):
    NONE = 0
    LOGOUT = 1
    ROTATED = 2
    REUSE_ATTACK = 3
    SECURITY_RESET = 4
    EXPIRED_CLEANUP = 5


@dataclass
class AuthenticationContext:
    user_id: str = ""
    session_id: str = ""
    scopes: List[str] = field(default_factory=list)
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_valid(self) -> bool:
        return bool(self.user_id)


@dataclass
class AccessTokenEntry:
    token_hash: str = ""
    context: AuthenticationContext = field(default_factory=AuthenticationContext)
    issued_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    parameters: Dict[str, Any] = field(default_factory=dict)

    def set_parameter(self, key: str, value: Any) -> None:
        self.parameters[key] = value

    def get_parameter(self, key: str, default: Any = None) -> Any:
        return self.parameters.get(key, default)


@dataclass
class RefreshTokenEntry:
    token_hash: str = ""
    context: AuthenticationContext = field(default_factory=AuthenticationContext)
    created_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    refresh_expiry_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    absolute_expiry_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    version: int = 1
    is_revoked: bool = False
    revoked_reason: RevocationReason = RevocationReason.NONE
    replaced_by_token_hash: Optional[str] = None
    custom_data: Dict[str, Any] = field(default_factory=dict)

    def set_parameter(self, key: str, value: Any) -> None:
        self.custom_data[key] = value

    def get_parameter(self, key: str, default: Any = None) -> Any:
        return self.custom_data.get(key, default)


@dataclass
class UserSessionIndexEntry:
    session_id: str = ""
    access_token_hash: str = ""
    refresh_token_hash: str = ""
    created_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_activity_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    client_ip: Optional[str] = None
    user_agent: Optional[str] = None


@dataclass
class UserSessionIndex:
    user_id: str = ""
    active_sessions: Dict[str, UserSessionIndexEntry] = field(default_factory=dict)


@dataclass
class TokenResult:
    plaintext_token: str = ""
    token_hash: str = ""
    expires_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class TokenPair:
    access_token: str = ""
    refresh_token: str = ""
    access_token_expires_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    refresh_token_expires_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    session_id: str = ""
    user_id: str = ""


@dataclass
class TokenValidationResult:
    is_valid: bool = False
    context: Optional[AuthenticationContext] = None
    error_message: Optional[str] = None
