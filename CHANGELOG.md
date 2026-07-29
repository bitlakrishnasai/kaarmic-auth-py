# Changelog

All notable changes to `kaarmic-auth-python` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-07-30

### Added
- **Configurable Transport Toggles:** Added `allow_header` and `allow_cookies` constructor flags in Flask (`KaarmicAuth`) and Django settings (`KAARMIC_AUTH_ALLOW_HEADER`, `KAARMIC_AUTH_ALLOW_COOKIES`) to allow disabling header-only or cookie-only checks.
- **Transport Hardening & Performance Documentation:** Documented microsecond CPU instruction savings and CSRF/XSS security hardening benefits when turning off unused transport modes.
- **Authentication vs. Authorization Scope Boundary:** Documented explicit boundary note clarifying that `Kaarmic.Auth` manages authentication lifecycle while passing `scopes` and `metadata` through to application-level authorization engines.
- **PyPI & Package SEO Metadata:** Added `keywords` metadata array in `pyproject.toml` and `setup.py` targeting `jwt`, `oauth2`, `session-management`, `token-revocation`, and `zero-plaintext`.
- **Architectural & Security Guide (`FEATURES.md`):** Created dedicated `FEATURES.md` guide detailing zero-plaintext storage, reuse attack auto-kill, optimistic rotation, and deployment matrices.

---

## [1.0.0] - 2026-07-29

### Added
- **Zero-Plaintext Token Hashing:** SHA-256 hash storage for access and refresh tokens across all backends.
- **Reuse Attack Detection & Lineage Tracking:** Automatic detection of revoked token reuse with instant user session termination across all devices.
- **Stateful Session Indexing:** `UserSessionIndex` tracking `session_id`, `access_token_hash`, `refresh_token_hash`, `client_ip`, `user_agent`, and `last_activity_utc`.
- **Optimistic Concurrency Control:** `try_rotate` lock-free token rotation under high concurrency.
- **Atomic Compensation Rollback:** Automated rollback on store failures during token issuance or refresh.
- **Configurable Transport Toggles:** `allow_header` and `allow_cookies` flags in Flask (`KaarmicAuth`) and Django (`KAARMIC_AUTH_ALLOW_HEADER`, `KAARMIC_AUTH_ALLOW_COOKIES`) to enable header-only or cookie-only modes.
- **Framework Integrations:** First-class Flask extension (`flask_ext.py`) and Django middleware (`django_ext.py`).
- **Storage Engines:** In-Memory storage engines (`MemoryAccessTokenStore`, `MemoryRefreshTokenStore`) and MongoDB persistent stores (`MongoRefreshTokenStore`, `MongoUserSessionIndexStore`).
- **SEO & Documentation:** Comprehensive comparison matrix, `FEATURES.md` architectural breakdown, and PyPI metadata.
