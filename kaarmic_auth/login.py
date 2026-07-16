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

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from .abstractions import (
    ILoginService,
    IAccessTokenStore,
    IRefreshTokenStore,
    IUserSessionIndexStore,
    ITokenCryptoService,
)
from .models import (
    AuthenticationContext,
    AccessTokenEntry,
    RefreshTokenEntry,
    UserSessionIndexEntry,
    TokenPair,
    RevocationReason,
)


class LoginService(ILoginService):
    """
    Orchestrates authentication lifecycle, enforcing:
    1. Zero-plaintext storage (only token hashes stored).
    2. Dictionary-driven expiry & metadata overrides (`LifetimeSeconds`, `LifetimeMinutes`, `ExpiresUtc`).
    3. Optimistic concurrency rotation & Reuse Attack detection (revoking all user sessions if a rotated token is presented).
    4. Atomic compensation rollback (preventing orphaned tokens when multi-store writes throw).
    """

    def __init__(
        self,
        access_token_store: IAccessTokenStore,
        refresh_token_store: IRefreshTokenStore,
        session_index_store: IUserSessionIndexStore,
        crypto_service: ITokenCryptoService,
        default_access_minutes: float = 15.0,
        default_refresh_days: float = 30.0,
    ):
        self._access_store = access_token_store
        self._refresh_store = refresh_token_store
        self._session_store = session_index_store
        self._crypto = crypto_service
        self._default_access_minutes = default_access_minutes
        self._default_refresh_days = default_refresh_days

    def _extract_expiry(
        self,
        params: Optional[Dict[str, Any]],
        default_delta: timedelta,
        now_utc: datetime,
    ) -> datetime:
        if not params:
            return now_utc + default_delta

        if "ExpiresUtc" in params and isinstance(params["ExpiresUtc"], datetime):
            dt = params["ExpiresUtc"]
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        if "LifetimeSeconds" in params:
            try:
                sec = float(params["LifetimeSeconds"])
                return now_utc + timedelta(seconds=sec)
            except (ValueError, TypeError):
                pass
        if "LifetimeMinutes" in params:
            try:
                min_val = float(params["LifetimeMinutes"])
                return now_utc + timedelta(minutes=min_val)
            except (ValueError, TypeError):
                pass

        return now_utc + default_delta

    def issue_tokens(
        self,
        context: AuthenticationContext,
        access_params: Optional[Dict[str, Any]] = None,
        refresh_params: Optional[Dict[str, Any]] = None,
    ) -> TokenPair:
        if not context or not context.is_valid:
            raise ValueError("AuthenticationContext is invalid or missing user_id.")

        if not context.session_id:
            context.session_id = uuid.uuid4().hex

        now_utc = datetime.now(timezone.utc)
        access_expires = self._extract_expiry(access_params, timedelta(minutes=self._default_access_minutes), now_utc)
        refresh_expires = self._extract_expiry(refresh_params, timedelta(days=self._default_refresh_days), now_utc)

        access_res = self._crypto.generate_token(32)
        refresh_res = self._crypto.generate_token(32)

        access_entry = AccessTokenEntry(
            token_hash=access_res.token_hash,
            context=context,
            issued_utc=now_utc,
            expires_utc=access_expires,
            parameters=dict(access_params or {}),
        )

        refresh_entry = RefreshTokenEntry(
            token_hash=refresh_res.token_hash,
            context=context,
            created_utc=now_utc,
            refresh_expiry_utc=refresh_expires,
            absolute_expiry_utc=now_utc + timedelta(days=self._default_refresh_days * 2),
            version=1,
            is_revoked=False,
            revoked_reason=RevocationReason.NONE,
            custom_data=dict(refresh_params or {}),
        )

        session_entry = UserSessionIndexEntry(
            session_id=context.session_id,
            access_token_hash=access_res.token_hash,
            refresh_token_hash=refresh_res.token_hash,
            created_utc=now_utc,
            last_activity_utc=now_utc,
            expires_utc=refresh_expires,
        )

        # Atomic Compensation Rollback Pattern
        access_stored = False
        refresh_stored = False
        try:
            self._access_store.store(access_entry)
            access_stored = True

            self._refresh_store.store(refresh_entry)
            refresh_stored = True

            self._session_store.store_session(context.user_id, session_entry)
        except Exception:
            if refresh_stored:
                try:
                    self._refresh_store.revoke(refresh_entry.token_hash, RevocationReason.SECURITY_RESET)
                except Exception:
                    pass
            if access_stored:
                try:
                    self._access_store.remove(access_entry.token_hash)
                except Exception:
                    pass
            raise

        return TokenPair(
            access_token=access_res.plaintext_token,
            refresh_token=refresh_res.plaintext_token,
            access_token_expires_at=access_expires,
            refresh_token_expires_at=refresh_expires,
            session_id=context.session_id,
            user_id=context.user_id,
        )

    def refresh_token(
        self,
        refresh_token: str,
        updated_context: Optional[AuthenticationContext] = None,
        access_params: Optional[Dict[str, Any]] = None,
        refresh_params: Optional[Dict[str, Any]] = None,
    ) -> TokenPair:
        if not refresh_token:
            raise ValueError("Refresh token cannot be empty.")

        old_hash = self._crypto.compute_hash(refresh_token)
        old_entry = self._refresh_store.get_by_hash(old_hash)

        if not old_entry:
            raise PermissionError("Refresh token not found.")

        now_utc = datetime.now(timezone.utc)

        # Reuse Attack Defense: if token was already revoked/rotated, an attacker is reusing it!
        if old_entry.is_revoked:
            user_id = old_entry.context.user_id if old_entry.context else ""
            if user_id:
                # Terminate all user sessions immediately!
                self.revoke_all_user_sessions(user_id)
            raise PermissionError("Reuse attack detected: revoked refresh token presented. All sessions terminated.")

        # Expiration check
        expiry = old_entry.refresh_expiry_utc
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if now_utc >= expiry:
            self._refresh_store.revoke(old_hash, RevocationReason.EXPIRED_CLEANUP)
            raise PermissionError("Refresh token expired.")

        context = updated_context or old_entry.context
        if not context or not context.is_valid:
            raise PermissionError("Invalid token context.")

        # Generate new pair
        access_expires = self._extract_expiry(access_params, timedelta(minutes=self._default_access_minutes), now_utc)
        refresh_expires = self._extract_expiry(refresh_params, timedelta(days=self._default_refresh_days), now_utc)

        access_res = self._crypto.generate_token(32)
        refresh_res = self._crypto.generate_token(32)

        new_entry = RefreshTokenEntry(
            token_hash=refresh_res.token_hash,
            context=context,
            created_utc=now_utc,
            refresh_expiry_utc=refresh_expires,
            absolute_expiry_utc=old_entry.absolute_expiry_utc,
            version=old_entry.version + 1,
            is_revoked=False,
            revoked_reason=RevocationReason.NONE,
            custom_data=dict(refresh_params or old_entry.custom_data),
        )

        rotated_entry = RefreshTokenEntry(
            token_hash=old_entry.token_hash,
            context=old_entry.context,
            created_utc=old_entry.created_utc,
            refresh_expiry_utc=old_entry.refresh_expiry_utc,
            absolute_expiry_utc=old_entry.absolute_expiry_utc,
            version=old_entry.version + 1,
            is_revoked=True,
            revoked_reason=RevocationReason.ROTATED,
            replaced_by_token_hash=refresh_res.token_hash,
            custom_data=old_entry.custom_data,
        )

        # Optimistic concurrency check
        if not self._refresh_store.try_rotate(rotated_entry, new_entry):
            raise PermissionError("Refresh token rotation race or optimistic concurrency conflict.")

        access_entry = AccessTokenEntry(
            token_hash=access_res.token_hash,
            context=context,
            issued_utc=now_utc,
            expires_utc=access_expires,
            parameters=dict(access_params or {}),
        )

        # Lazy eviction: drop the old access token from memory using the
        # exact hash recorded in the session index — no background scan needed.
        old_session = self._session_store.get_session(context.user_id, context.session_id)
        if old_session and old_session.access_token_hash:
            self._access_store.remove(old_session.access_token_hash)

        self._access_store.store(access_entry)

        # Update session index: atomically replace old access+refresh hashes
        session_entry = UserSessionIndexEntry(
            session_id=context.session_id,
            access_token_hash=access_res.token_hash,
            refresh_token_hash=refresh_res.token_hash,
            created_utc=now_utc,
            last_activity_utc=now_utc,
            expires_utc=refresh_expires,
        )
        self._session_store.store_session(context.user_id, session_entry)

        return TokenPair(
            access_token=access_res.plaintext_token,
            refresh_token=refresh_res.plaintext_token,
            access_token_expires_at=access_expires,
            refresh_token_expires_at=refresh_expires,
            session_id=context.session_id,
            user_id=context.user_id,
        )

    def revoke_refresh_token(self, refresh_token: str, reason: RevocationReason) -> None:
        if not refresh_token:
            return
        token_hash = self._crypto.compute_hash(refresh_token)
        self._refresh_store.revoke(token_hash, reason)

    def revoke_session(self, user_id: str, session_id: str) -> None:
        self._session_store.remove_session(user_id, session_id)

    def revoke_all_user_sessions(self, user_id: str) -> None:
        self._session_store.remove_all_sessions(user_id)

    def cleanup_expired_tokens(self) -> None:
        now_utc = datetime.now(timezone.utc)
        self._access_store.cleanup_expired(now_utc)
        self._refresh_store.cleanup_expired(now_utc)
