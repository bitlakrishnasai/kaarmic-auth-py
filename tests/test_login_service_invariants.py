import pytest
from datetime import datetime, timezone
from kaarmic_auth import (
    LoginService,
    TokenCryptoService,
    MemoryAccessTokenStore,
    MemoryUserSessionIndexStore,
    AuthenticationContext,
    IRefreshTokenStore,
    RefreshTokenEntry,
    RevocationReason,
)


class MockRefreshTokenStore(IRefreshTokenStore):
    def __init__(self, throw_on_store: bool = False):
        self.entries = {}
        self.throw_on_store = throw_on_store

    def store(self, entry: RefreshTokenEntry) -> None:
        if self.throw_on_store:
            raise RuntimeError("Simulated refresh store failure!")
        self.entries[entry.token_hash] = entry

    def get_by_hash(self, token_hash: str):
        return self.entries.get(token_hash)

    def try_rotate(self, old_entry: RefreshTokenEntry, new_entry: RefreshTokenEntry) -> bool:
        if old_entry.token_hash not in self.entries:
            return False
        # Verify version match
        cur = self.entries[old_entry.token_hash]
        if cur.version != old_entry.version - 1:
            return False
        self.entries[old_entry.token_hash] = old_entry
        self.entries[new_entry.token_hash] = new_entry
        return True

    def revoke(self, token_hash: str, reason: RevocationReason) -> None:
        if token_hash in self.entries:
            self.entries[token_hash].is_revoked = True
            self.entries[token_hash].revoked_reason = reason

    def cleanup_expired(self, cutoff_utc: datetime) -> int:
        return 0


def test_dictionary_expiry_overrides_and_parameters():
    access_store = MemoryAccessTokenStore()
    refresh_store = MockRefreshTokenStore()
    session_store = MemoryUserSessionIndexStore()
    crypto = TokenCryptoService()

    service = LoginService(access_store, refresh_store, session_store, crypto)

    ctx = AuthenticationContext(user_id="user_alpha")
    access_params = {"LifetimeSeconds": 120.0, "Role": "Admin"}
    refresh_params = {"LifetimeMinutes": 60.0, "App": "Web"}

    now = datetime.now(timezone.utc)
    pair = service.issue_tokens(ctx, access_params, refresh_params)

    assert (pair.access_token_expires_at - now).total_seconds() <= 121
    assert (pair.access_token_expires_at - now).total_seconds() >= 119
    assert (pair.refresh_token_expires_at - now).total_seconds() <= 3601
    assert (pair.refresh_token_expires_at - now).total_seconds() >= 3599

    # Check stored parameters
    acc_hash = crypto.compute_hash(pair.access_token)
    acc_entry = access_store.get_by_hash(acc_hash)
    assert acc_entry.get_parameter("Role") == "Admin"

    ref_hash = crypto.compute_hash(pair.refresh_token)
    ref_entry = refresh_store.get_by_hash(ref_hash)
    assert ref_entry.get_parameter("App") == "Web"


def test_optimistic_concurrency_and_reuse_attack_defense():
    access_store = MemoryAccessTokenStore()
    refresh_store = MockRefreshTokenStore()
    session_store = MemoryUserSessionIndexStore()
    crypto = TokenCryptoService()

    service = LoginService(access_store, refresh_store, session_store, crypto)

    ctx = AuthenticationContext(user_id="user_beta")
    pair1 = service.issue_tokens(ctx)

    # Verify session indexed
    assert session_store.get_by_user_id("user_beta") is not None
    assert len(session_store.get_by_user_id("user_beta").active_sessions) == 1

    # Rotate refresh token
    pair2 = service.refresh_token(pair1.refresh_token)
    assert pair2.refresh_token != pair1.refresh_token

    # The old token is now rotated (version + 1, is_revoked=True)
    old_hash = crypto.compute_hash(pair1.refresh_token)
    old_entry = refresh_store.get_by_hash(old_hash)
    assert old_entry.is_revoked is True
    assert old_entry.revoked_reason == RevocationReason.ROTATED
    assert old_entry.version == 2

    # Reuse Attack! Re-presenting pair1.refresh_token MUST raise PermissionError and revoke ALL sessions!
    with pytest.raises(PermissionError) as exc_info:
        service.refresh_token(pair1.refresh_token)
    assert "Reuse attack detected" in str(exc_info.value)

    # Verify all sessions for user_beta were immediately terminated!
    assert session_store.get_by_user_id("user_beta") is None


def test_atomic_compensation_rollback():
    access_store = MemoryAccessTokenStore()
    refresh_store = MockRefreshTokenStore(throw_on_store=True)
    session_store = MemoryUserSessionIndexStore()
    crypto = TokenCryptoService()

    service = LoginService(access_store, refresh_store, session_store, crypto)
    ctx = AuthenticationContext(user_id="user_gamma")

    with pytest.raises(RuntimeError) as exc_info:
        service.issue_tokens(ctx)
    assert "Simulated refresh store failure" in str(exc_info.value)

    # Verify access_store was cleanly rollbacked!
    # Because refresh_store threw, access_store.remove was invoked in compensation block.
    assert len(access_store._store) == 0
