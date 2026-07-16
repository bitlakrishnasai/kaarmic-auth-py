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

from datetime import datetime, timezone
from typing import Optional
from .abstractions import ITokenValidationService, IAccessTokenStore, ITokenCryptoService
from .models import TokenValidationResult


class TokenValidationService(ITokenValidationService):
    """
    Validates access tokens via O(1) hash lookup and strict UTC expiration check.
    Does NOT iterate over token collections or compare hashes in Python loops.
    """

    def __init__(
        self,
        access_token_store: IAccessTokenStore,
        crypto_service: ITokenCryptoService,
    ):
        self._access_token_store = access_token_store
        self._crypto_service = crypto_service

    def validate_access_token(self, token: str) -> TokenValidationResult:
        if not token:
            return TokenValidationResult(is_valid=False, error_message="Token is empty.")

        try:
            token_hash = self._crypto_service.compute_hash(token)
            entry = self._access_token_store.get_by_hash(token_hash)

            if not entry:
                return TokenValidationResult(is_valid=False, error_message="Token not found or expired.")

            now_utc = datetime.now(timezone.utc)
            # Ensure timezone awareness for comparison
            expires_utc = entry.expires_utc
            if expires_utc.tzinfo is None:
                expires_utc = expires_utc.replace(tzinfo=timezone.utc)

            if now_utc >= expires_utc:
                # Proactively clean up from cache if expired
                self._access_token_store.remove(token_hash)
                return TokenValidationResult(is_valid=False, error_message="Token has expired.")

            if not entry.context or not entry.context.is_valid:
                return TokenValidationResult(is_valid=False, error_message="Token context invalid.")

            return TokenValidationResult(is_valid=True, context=entry.context)

        except Exception as e:
            return TokenValidationResult(is_valid=False, error_message=f"Validation error: {str(e)}")
