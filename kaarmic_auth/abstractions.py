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

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Optional, Dict, Any
from .models import (
    AccessTokenEntry,
    RefreshTokenEntry,
    UserSessionIndex,
    UserSessionIndexEntry,
    TokenResult,
    TokenPair,
    TokenValidationResult,
    AuthenticationContext,
    RevocationReason,
)


class IAccessTokenStore(ABC):
    @abstractmethod
    def store(self, entry: AccessTokenEntry) -> None:
        pass

    @abstractmethod
    def get_by_hash(self, token_hash: str) -> Optional[AccessTokenEntry]:
        pass

    @abstractmethod
    def remove(self, token_hash: str) -> None:
        pass

    @abstractmethod
    def cleanup_expired(self, cutoff_utc: datetime) -> int:
        pass


class IRefreshTokenStore(ABC):
    @abstractmethod
    def store(self, entry: RefreshTokenEntry) -> None:
        pass

    @abstractmethod
    def get_by_hash(self, token_hash: str) -> Optional[RefreshTokenEntry]:
        pass

    @abstractmethod
    def try_rotate(self, old_entry: RefreshTokenEntry, new_entry: RefreshTokenEntry) -> bool:
        pass

    @abstractmethod
    def revoke(self, token_hash: str, reason: RevocationReason) -> None:
        pass

    @abstractmethod
    def cleanup_expired(self, cutoff_utc: datetime) -> int:
        pass


class IUserSessionIndexStore(ABC):
    @abstractmethod
    def get_by_user_id(self, user_id: str) -> Optional[UserSessionIndex]:
        pass

    @abstractmethod
    def get_session(self, user_id: str, session_id: str) -> Optional[UserSessionIndexEntry]:
        """Return a single session entry by user_id + session_id, or None."""
        pass

    @abstractmethod
    def store_session(self, user_id: str, entry: UserSessionIndexEntry) -> None:
        pass

    @abstractmethod
    def remove_session(self, user_id: str, session_id: str) -> None:
        pass

    @abstractmethod
    def remove_all_sessions(self, user_id: str) -> None:
        pass


class ITokenCryptoService(ABC):
    @abstractmethod
    def generate_token(self, length_bytes: int = 32) -> TokenResult:
        pass

    @abstractmethod
    def compute_hash(self, plaintext_token: str) -> str:
        pass


class ITokenValidationService(ABC):
    @abstractmethod
    def validate_access_token(self, token: str) -> TokenValidationResult:
        pass


class ILoginService(ABC):
    @abstractmethod
    def issue_tokens(
        self,
        context: AuthenticationContext,
        access_params: Optional[Dict[str, Any]] = None,
        refresh_params: Optional[Dict[str, Any]] = None,
    ) -> TokenPair:
        pass

    @abstractmethod
    def refresh_token(
        self,
        refresh_token: str,
        updated_context: Optional[AuthenticationContext] = None,
        access_params: Optional[Dict[str, Any]] = None,
        refresh_params: Optional[Dict[str, Any]] = None,
    ) -> TokenPair:
        pass

    @abstractmethod
    def revoke_refresh_token(self, refresh_token: str, reason: RevocationReason) -> None:
        pass

    @abstractmethod
    def revoke_session(self, user_id: str, session_id: str) -> None:
        pass

    @abstractmethod
    def revoke_all_user_sessions(self, user_id: str) -> None:
        pass

    @abstractmethod
    def cleanup_expired_tokens(self) -> None:
        pass
