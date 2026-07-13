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

import hashlib
import secrets
from datetime import datetime, timezone
from .abstractions import ITokenCryptoService
from .models import TokenResult


class TokenCryptoService(ITokenCryptoService):
    """
    Enforces the zero-plaintext invariant: generates cryptographically secure
    URL-safe tokens and strictly calculates SHA256 hashes for durable/cached storage.
    """

    def generate_token(self, length_bytes: int = 32) -> TokenResult:
        if length_bytes < 16:
            raise ValueError("Token length must be at least 16 bytes for security.")
        
        # Generate cryptographically secure random bytes and convert to URL-safe token
        plaintext = secrets.token_urlsafe(length_bytes)
        token_hash = self.compute_hash(plaintext)

        return TokenResult(
            plaintext_token=plaintext,
            token_hash=token_hash,
            expires_utc=datetime.now(timezone.utc),
        )

    def compute_hash(self, plaintext_token: str) -> str:
        if not plaintext_token:
            raise ValueError("Cannot compute hash of empty or null token.")
        return hashlib.sha256(plaintext_token.encode("utf-8")).hexdigest()
