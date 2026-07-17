import pytest
from datetime import datetime, timezone, timedelta
from kaarmic_auth import (
    TokenCryptoService,
    MemoryAccessTokenStore,
    MemoryUserSessionIndexStore,
    AccessTokenEntry,
    AuthenticationContext,
    UserSessionIndexEntry,
)


def test_crypto_generates_zero_plaintext_hash():
    crypto = TokenCryptoService()
    res = crypto.generate_token(32)
    assert len(res.plaintext_token) > 0
    assert len(res.token_hash) == 64  # SHA256 hex string
    assert res.plaintext_token != res.token_hash
    assert crypto.compute_hash(res.plaintext_token) == res.token_hash


def test_memory_access_token_store_indexed_lookups():
    store = MemoryAccessTokenStore()
    entry = AccessTokenEntry(
        token_hash="a1b2c3d4",
        context=AuthenticationContext(user_id="user_123"),
        expires_utc=datetime.now(timezone.utc) + timedelta(minutes=15),
    )
    store.store(entry)
    retrieved = store.get_by_hash("a1b2c3d4")
    assert retrieved is not None
    assert retrieved.context.user_id == "user_123"

    assert store.get_by_hash("nonexistent") is None


def test_memory_session_index_store():
    store = MemoryUserSessionIndexStore()
    s_entry = UserSessionIndexEntry(
        session_id="sess_abc",
        access_token_hash="hash_a",
        refresh_token_hash="hash_r",
    )
    store.store_session("user_999", s_entry)
    idx = store.get_by_user_id("user_999")
    assert idx is not None
    assert "sess_abc" in idx.active_sessions

    store.remove_session("user_999", "sess_abc")
    assert store.get_by_user_id("user_999") is None
