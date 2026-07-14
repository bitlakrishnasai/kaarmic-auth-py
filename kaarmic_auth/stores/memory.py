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

import threading
from datetime import datetime, timezone
from typing import Optional, Dict
from ..abstractions import IAccessTokenStore, IUserSessionIndexStore
from ..models import AccessTokenEntry, UserSessionIndex, UserSessionIndexEntry


class MemoryAccessTokenStore(IAccessTokenStore):
    """
    Thread-safe, high-speed O(1) indexed in-memory store for access tokens.
    """

    def __init__(self):
        self._store: Dict[str, AccessTokenEntry] = {}
        self._lock = threading.RLock()

    def store(self, entry: AccessTokenEntry) -> None:
        if not entry.token_hash:
            raise ValueError("TokenHash cannot be empty.")
        with self._lock:
            self._store[entry.token_hash] = entry

    def get_by_hash(self, token_hash: str) -> Optional[AccessTokenEntry]:
        if not token_hash:
            return None
        with self._lock:
            return self._store.get(token_hash)

    def remove(self, token_hash: str) -> None:
        if not token_hash:
            return
        with self._lock:
            self._store.pop(token_hash, None)

    def cleanup_expired(self, cutoff_utc: datetime) -> int:
        if cutoff_utc.tzinfo is None:
            cutoff_utc = cutoff_utc.replace(tzinfo=timezone.utc)
        removed = 0
        with self._lock:
            expired_keys = [
                k
                for k, v in self._store.items()
                if (v.expires_utc.tzinfo and v.expires_utc <= cutoff_utc)
                or (not v.expires_utc.tzinfo and v.expires_utc.replace(tzinfo=timezone.utc) <= cutoff_utc)
            ]
            for k in expired_keys:
                del self._store[k]
                removed += 1
        return removed


class MemoryUserSessionIndexStore(IUserSessionIndexStore):
    """
    Thread-safe O(1) indexed in-memory store mapping UserId -> Active Sessions.
    Allows instant termination of all user sessions or specific session IDs without table scans.
    """

    def __init__(self):
        self._store: Dict[str, UserSessionIndex] = {}
        self._lock = threading.RLock()

    def get_by_user_id(self, user_id: str) -> Optional[UserSessionIndex]:
        if not user_id:
            return None
        with self._lock:
            idx = self._store.get(user_id)
            if not idx:
                return None
            # Return a shallow copy of active_sessions
            return UserSessionIndex(
                user_id=idx.user_id,
                active_sessions=dict(idx.active_sessions),
            )

    def get_session(self, user_id: str, session_id: str) -> Optional[UserSessionIndexEntry]:
        if not user_id or not session_id:
            return None
        with self._lock:
            idx = self._store.get(user_id)
            if not idx:
                return None
            return idx.active_sessions.get(session_id)

    def store_session(self, user_id: str, entry: UserSessionIndexEntry) -> None:
        if not user_id or not entry.session_id:
            return
        with self._lock:
            if user_id not in self._store:
                self._store[user_id] = UserSessionIndex(user_id=user_id, active_sessions={})
            self._store[user_id].active_sessions[entry.session_id] = entry

    def remove_session(self, user_id: str, session_id: str) -> None:
        if not user_id or not session_id:
            return
        with self._lock:
            idx = self._store.get(user_id)
            if idx and session_id in idx.active_sessions:
                del idx.active_sessions[session_id]
                if not idx.active_sessions:
                    del self._store[user_id]

    def remove_all_sessions(self, user_id: str) -> None:
        if not user_id:
            return
        with self._lock:
            self._store.pop(user_id, None)
