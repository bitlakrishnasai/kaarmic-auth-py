# Kaarmic.Auth Features, Architecture & Security Guide

This document provides an in-depth technical breakdown of `Kaarmic.Auth`'s design philosophy, security invariants, performance characteristics, and comparative advantages over standard **JWT**, **OAuth**, and **OAuth 2.0**.

---

## Table of Contents

- [Architectural Overview](#architectural-overview)
- [Quick Comparison Matrix](#quick-comparison-matrix)
- [Core Features & Security Invariants](#core-features--security-invariants)
  - [1. Zero-Plaintext Invariant](#1-zero-plaintext-invariant)
  - [2. Automatic Reuse Attack Detection & Instant Global Revocation](#2-automatic-reuse-attack-detection--instant-global-revocation)
  - [3. Stateful Session Indexing (`UserSessionIndex`)](#3-stateful-session-indexing-usersessionindex)
  - [4. Optimistic Concurrency Control (`try_rotate`)](#4-optimistic-concurrency-control-try_rotate)
  - [5. Atomic Compensation Rollback Pattern](#5-atomic-compensation-rollback-pattern)
  - [6. Configurable Dual Transport Toggles](#6-configurable-dual-transport-toggles)
  - [7. Fast O(1) Fast-Store Context Hydration](#7-fast-o1-fast-store-context-hydration)
- [Authentication vs. Authorization Boundary](#authentication-vs-authorization-boundary)
- [Transport Security & Deployment Strategies](#transport-security--deployment-strategies)

---

## Architectural Overview

`Kaarmic.Auth` is a stateful, session-indexed authentication library built specifically for **1st-party web and mobile application authentication**. 

While stateless JWTs and OAuth 2.0 delegation frameworks were designed for specific distributed use cases, using them for primary application session management introduces critical security vulnerabilities (unrevokable stolen tokens, plaintext data at rest) and high operational latency (token introspection calls, asymmetric RSA verification overhead).

`Kaarmic.Auth` solves these issues by pairing cryptographically secure random token generation with fast **$O(1)$ SHA-256 hash storage** and a central `UserSessionIndex`.

---

## Quick Comparison Matrix

| Feature / Dimension | OAuth | Standard JWT | OAuth 2.0 | Kaarmic.Auth |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Target** | 3rd-party delegation | Token data format | 3rd-party authorization flows | **1st-party app auth & session management** |
| **State Model** | Stateless / Opaque | Stateless | Stateless / Delegated | **Stateful (Indexed)** |
| **Data At Rest Security** | Plaintext tokens in DB | Plaintext payload (base64 JSON) | Opaque/signed tokens in DB | ✅ **Zero-Plaintext Invariant (SHA-256 hashes only)** |
| **Single Session Revocation** | ❌ Unsupported | ❌ No (requires complex blacklist) | ⚠️ Partial / Store dependent | ✅ **Instant (O(1) Hash Revocation)** |
| **Multi-Session Revocation** | ❌ No session state | ❌ No session state | ❌ No session state | ✅ **Instant (UserSessionIndex kill all)** |
| **Reuse Attack Detection** | ❌ No lineage tracking | ❌ No lineage tracking | ⚠️ Optional / standard-dependent | ✅ **Automatic rotation lineage & instant auto-kill** |
| **Concurrent Rotation Safety** | ❌ Prone to races | ❌ Prone to races | ❌ Prone to refresh race conditions | ✅ **Optimistic concurrency lock-free rotation (`try_rotate`)** |
| **Multi-Device / IP & UA Tracking** | ❌ No device state | ❌ No device state | ❌ No device state | ✅ **Built-in `UserSessionIndex` per user** |
| **Auth Time Complexity** | O(n) (Introspection DB lookup) | O(n) (Crypto signature verification) | O(n) (Introspection / UserInfo) | **O(1)** (Fast Hash Lookup) |
| **Built-in Authorization Enforcement** | ⚠️ Partial (Scopes) | ⚠️ Claims payload | ⚠️ Delegated scopes | ❌ **Authentication only** (Scope/Metadata passthrough) |

---

## Core Features & Security Invariants

### 1. Zero-Plaintext Invariant

- **The Problem:** Standard JWT payloads are unencrypted base64 JSON strings readable by anyone possessing the token or reading server logs. Opaque OAuth tokens stored in plaintext DBs leave active credentials exposed if a database backup or replica is breached.
- **Kaarmic.Auth Solution:** Enforces a strict zero-plaintext storage invariant. Plaintext tokens exist **only in transit** (client cookies/headers). Data stores (memory, Redis, MongoDB) contain **only SHA-256 token hashes**. If your database is compromised, an attacker gains zero usable tokens.

### 2. Automatic Reuse Attack Detection & Instant Global Revocation

- **The Problem:** Standard stateless JWTs cannot be revoked prior to their expiration without introducing centralized revocation lists. OAuth2 refresh token rotation is often vulnerable to replay attacks if stolen refresh tokens are reused.
- **Kaarmic.Auth Solution:** Tracks refresh token rotation lineage (`version` and `replaced_by_token_hash`). If an attacker attempts to reuse an old, rotated refresh token, Kaarmic.Auth immediately detects a **Reuse Attack**, invalidates the token chain, and **instantly revokes ALL active sessions** for that user across all devices.

### 3. Stateful Session Indexing (`UserSessionIndex`)

- **The Problem:** Pure JWT auth lacks server-side session index awareness. You cannot list a user's logged-in devices, monitor client IP/User-Agent metadata, or perform a "log out all other devices" action.
- **Kaarmic.Auth Solution:** Maintains a lightweight `UserSessionIndex` per user (`session_id`, `access_token_hash`, `refresh_token_hash`, `client_ip`, `user_agent`, `last_activity_utc`). Provides out-of-the-box support for multi-device management, granular session termination, and mandatory session resets on password changes.

### 4. Optimistic Concurrency Control (`try_rotate`)

- **The Problem:** Concurrent client requests (e.g., parallel web fetches on page load) during a refresh token rotation often trigger race conditions where one request invalidates the refresh token while another request is in flight, resulting in unexpected user logouts.
- **Kaarmic.Auth Solution:** Employs optimistic concurrency control (`try_rotate`) during token rotation, ensuring seamless lock-free token swaps without race conditions or unexpected session terminations under high concurrency.

### 5. Atomic Compensation Rollback Pattern

- **The Problem:** When writing tokens across multiple storage layers (e.g., fast in-memory access store + persistent Mongo refresh store + session index store), unhandled store failures can leave orphaned or dangling tokens.
- **Kaarmic.Auth Solution:** Executes atomic compensation rollbacks. If any downstream store fails during token issuance or refresh, all newly stored tokens in memory or database are cleaned up immediately, maintaining store consistency.

### 6. Configurable Dual Transport Toggles

- **The Problem:** Applications have different security boundaries. Web applications require HttpOnly cookies to prevent XSS token theft, while mobile apps and microservices require `Authorization: Bearer` headers.
- **Kaarmic.Auth Solution:** Supports both HttpOnly `SameSite` cookies and `Authorization: Bearer` headers out of the box. Both default to `True`, but developers can turn off either check via configuration:
  - **Flask:** `KaarmicAuth(app, ..., allow_cookies=False)` or `allow_header=False`
  - **Django:** `KAARMIC_AUTH_ALLOW_COOKIES = False` or `KAARMIC_AUTH_ALLOW_HEADER = False`
  - **Security & Efficiency Benefit:** Turning off unused transport channels hardens security (e.g., eliminating CSRF vectors by disabling cookies for pure REST APIs) and saves CPython bytecode execution cycles per request at scale.

### 7. Fast O(1) Fast-Store Context Hydration

- **The Problem:** Validating OAuth tokens often requires network calls to token introspection endpoints (RFC 7662) or querying the user DB on every HTTP request.
- **Kaarmic.Auth Solution:** Validates access tokens via an O(1) fast hash lookup and hydrates a rich `AuthenticationContext` (`user_id`, `tenant_id`, `client_id`, `scopes`, and custom `metadata`). Provides full request context on every endpoint without making user database queries.

---

## Authentication vs. Authorization Boundary

> [!NOTE]
> **Scope Responsibility**:
> `Kaarmic.Auth` is explicitly designed as an **Authentication & Session Lifecycle Engine** (identity verification, token issuance, session index tracking, rotation, and instant revocation). It does **not** currently provide built-in **Authorization** policies or Role-Based Access Control (RBAC/ABAC) enforcement. While `AuthenticationContext` passes through `scopes` and custom `metadata` for your application to inspect, access control enforcement remains the responsibility of your application codebase or dedicated authorization library (e.g., Casbin).

---

## Transport Security & Deployment Strategies

| Deployment Target | Recommended Configuration | Security Objective |
| :--- | :--- | :--- |
| **Web SPA / Traditional Web App** | `allow_cookies=True`, `allow_header=False` | Enforces `HttpOnly`, `SameSite=Lax/Strict` cookies to eliminate XSS token theft. |
| **Mobile Apps & REST APIs** | `allow_header=True`, `allow_cookies=False` | Enforces `Authorization: Bearer <token>` headers to eliminate CSRF risks. |
| **Hybrid Web + Mobile Backend** | `allow_header=True`, `allow_cookies=True` (Default) | Accepts Bearer headers for mobile clients and HttpOnly cookies for web clients seamlessly. |

---

## Version & Feature Release Index

| Feature / Capability | Introduced In | Description | Status |
| :--- | :--- | :--- | :--- |
| **Zero-Plaintext Token Hashes** | `v1.0.0` | SHA-256 token hashing for access & refresh tokens | Active |
| **Reuse Attack Auto-Kill** | `v1.0.0` | Lineage tracking & automatic multi-session termination | Active |
| **UserSessionIndex** | `v1.0.0` | Stateful per-user active session registry & device tracking | Active |
| **Optimistic Token Rotation** | `v1.0.0` | `try_rotate` lock-free concurrent rotation | Active |
| **Atomic Compensation Rollback**| `v1.0.0` | Storage rollback handler on multi-store failures | Active |
| **Transport Toggles (`allow_*`)** | `v1.1.0` | Configurable header-only or cookie-only modes | Active |
| **Flask Extension (`flask_ext`)**| `v1.0.0` | `@login_required`, `current_user()`, `KaarmicAuth` extension | Active |
| **Django Middleware (`django_ext`)**| `v1.0.0` | `KaarmicAuthMiddleware`, `@login_required` decorator | Active |

For complete release-by-release notes, see **[CHANGELOG.md](CHANGELOG.md)**.
