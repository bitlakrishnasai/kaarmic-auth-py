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
from typing import Optional, Dict, Any
from pymongo.collection import Collection
from pymongo.errors import PyMongoError
from ..abstractions import IRefreshTokenStore, IUserSessionIndexStore
from ..models import (
    RefreshTokenEntry,
    AuthenticationContext,
    RevocationReason,
    UserSessionIndex,
    UserSessionIndexEntry,
)


class MongoRefreshTokenStore(IRefreshTokenStore):
    """
    Durable MongoDB store for refresh tokens.
    Uses unique index on `token_hash` and optimistic version matching for rotation.
    """

    def __init__(self, collection: Collection):
        self._col = collection
        self._col.create_index("token_hash", unique=True)

    def _to_doc(self, entry: RefreshTokenEntry) -> Dict[str, Any]:
        return {
            "token_hash": entry.token_hash,
            "user_id": entry.context.user_id if entry.context else "",
            "session_id": entry.context.session_id if entry.context else "",
            "scopes": entry.context.scopes if entry.context else [],
            "tenant_id": entry.context.tenant_id if entry.context else None,
            "client_id": entry.context.client_id if entry.context else None,
            "metadata": entry.context.metadata if entry.context else {},
            "created_utc": entry.created_utc,
            "refresh_expiry_utc": entry.refresh_expiry_utc,
            "absolute_expiry_utc": entry.absolute_expiry_utc,
            "version": entry.version,
            "is_revoked": entry.is_revoked,
            "revoked_reason": int(entry.revoked_reason),
            "replaced_by_token_hash": entry.replaced_by_token_hash,
            "custom_data": entry.custom_data,
        }

    def _from_doc(self, doc: Dict[str, Any]) -> RefreshTokenEntry:
        context = AuthenticationContext(
            user_id=doc.get("user_id", ""),
            session_id=doc.get("session_id", ""),
            scopes=doc.get("scopes", []),
            tenant_id=doc.get("tenant_id"),
            client_id=doc.get("client_id"),
            metadata=doc.get("metadata", {}),
        )
        created_utc = doc.get("created_utc", datetime.now(timezone.utc))
        if isinstance(created_utc, datetime) and created_utc.tzinfo is None:
            created_utc = created_utc.replace(tzinfo=timezone.utc)

        refresh_expiry_utc = doc.get("refresh_expiry_utc", datetime.now(timezone.utc))
        if isinstance(refresh_expiry_utc, datetime) and refresh_expiry_utc.tzinfo is None:
            refresh_expiry_utc = refresh_expiry_utc.replace(tzinfo=timezone.utc)

        absolute_expiry_utc = doc.get("absolute_expiry_utc", datetime.now(timezone.utc))
        if isinstance(absolute_expiry_utc, datetime) and absolute_expiry_utc.tzinfo is None:
            absolute_expiry_utc = absolute_expiry_utc.replace(tzinfo=timezone.utc)

        return RefreshTokenEntry(
            token_hash=doc["token_hash"],
            context=context,
            created_utc=created_utc,
            refresh_expiry_utc=refresh_expiry_utc,
            absolute_expiry_utc=absolute_expiry_utc,
            version=doc.get("version", 1),
            is_revoked=doc.get("is_revoked", False),
            revoked_reason=RevocationReason(doc.get("revoked_reason", 0)),
            replaced_by_token_hash=doc.get("replaced_by_token_hash"),
            custom_data=doc.get("custom_data", {}),
        )

    def store(self, entry: RefreshTokenEntry) -> None:
        if not entry.token_hash:
            raise ValueError("TokenHash cannot be empty.")
        doc = self._to_doc(entry)
        self._col.replace_one({"token_hash": entry.token_hash}, doc, upsert=True)

    def get_by_hash(self, token_hash: str) -> Optional[RefreshTokenEntry]:
        if not token_hash:
            return None
        doc = self._col.find_one({"token_hash": token_hash})
        if not doc:
            return None
        return self._from_doc(doc)

    def try_rotate(self, old_entry: RefreshTokenEntry, new_entry: RefreshTokenEntry) -> bool:
        if not old_entry.token_hash or not new_entry.token_hash:
            return False

        old_doc = self._to_doc(old_entry)
        new_doc = self._to_doc(new_entry)

        # Optimistic concurrency: update old_entry ONLY if token_hash and version exact match!
        result = self._col.update_one(
            {"token_hash": old_entry.token_hash, "version": old_entry.version - 1},
            {"$set": {
                "is_revoked": old_doc["is_revoked"],
                "revoked_reason": old_doc["revoked_reason"],
                "version": old_doc["version"],
                "replaced_by_token_hash": old_doc["replaced_by_token_hash"],
            }},
        )

        if result.modified_count == 0:
            return False

        self._col.replace_one({"token_hash": new_entry.token_hash}, new_doc, upsert=True)
        return True

    def revoke(self, token_hash: str, reason: RevocationReason) -> None:
        if not token_hash:
            return
        self._col.update_one(
            {"token_hash": token_hash},
            {"$set": {"is_revoked": True, "revoked_reason": int(reason)}},
        )

    def cleanup_expired(self, cutoff_utc: datetime) -> int:
        res = self._col.delete_many({"refresh_expiry_utc": {"$lte": cutoff_utc}})
        return res.deleted_count


class MongoUserSessionIndexStore(IUserSessionIndexStore):
    """
    Durable MongoDB store for O(1) user session indexing.
    """

    def __init__(self, collection: Collection):
        self._col = collection
        self._col.create_index("user_id", unique=True)

    def get_by_user_id(self, user_id: str) -> Optional[UserSessionIndex]:
        if not user_id:
            return None
        doc = self._col.find_one({"user_id": user_id})
        if not doc:
            return None

        active_sessions = {}
        for s_id, s_data in doc.get("active_sessions", {}).items():
            active_sessions[s_id] = UserSessionIndexEntry(
                session_id=s_data.get("session_id", s_id),
                access_token_hash=s_data.get("access_token_hash", ""),
                refresh_token_hash=s_data.get("refresh_token_hash", ""),
                created_utc=s_data.get("created_utc", datetime.now(timezone.utc)),
                last_activity_utc=s_data.get("last_activity_utc", datetime.now(timezone.utc)),
                expires_utc=s_data.get("expires_utc", datetime.now(timezone.utc)),
                client_ip=s_data.get("client_ip"),
                user_agent=s_data.get("user_agent"),
            )

        return UserSessionIndex(user_id=user_id, active_sessions=active_sessions)

    def get_session(self, user_id: str, session_id: str) -> Optional[UserSessionIndexEntry]:
        if not user_id or not session_id:
            return None
        doc = self._col.find_one(
            {"user_id": user_id},
            {f"active_sessions.{session_id}": 1}
        )
        if not doc:
            return None
        s_data = doc.get("active_sessions", {}).get(session_id)
        if not s_data:
            return None
        return UserSessionIndexEntry(
            session_id=s_data.get("session_id", session_id),
            access_token_hash=s_data.get("access_token_hash", ""),
            refresh_token_hash=s_data.get("refresh_token_hash", ""),
            created_utc=s_data.get("created_utc", datetime.now(timezone.utc)),
            last_activity_utc=s_data.get("last_activity_utc", datetime.now(timezone.utc)),
            expires_utc=s_data.get("expires_utc", datetime.now(timezone.utc)),
            client_ip=s_data.get("client_ip"),
            user_agent=s_data.get("user_agent"),
        )

    def store_session(self, user_id: str, entry: UserSessionIndexEntry) -> None:
        if not user_id or not entry.session_id:
            return

        session_doc = {
            "session_id": entry.session_id,
            "access_token_hash": entry.access_token_hash,
            "refresh_token_hash": entry.refresh_token_hash,
            "created_utc": entry.created_utc,
            "last_activity_utc": entry.last_activity_utc,
            "expires_utc": entry.expires_utc,
            "client_ip": entry.client_ip,
            "user_agent": entry.user_agent,
        }

        self._col.update_one(
            {"user_id": user_id},
            {"$set": {f"active_sessions.{entry.session_id}": session_doc}},
            upsert=True,
        )

    def remove_session(self, user_id: str, session_id: str) -> None:
        if not user_id or not session_id:
            return
        self._col.update_one(
            {"user_id": user_id},
            {"$unset": {f"active_sessions.{session_id}": ""}},
        )

    def remove_all_sessions(self, user_id: str) -> None:
        if not user_id:
            return
        self._col.delete_one({"user_id": user_id})
