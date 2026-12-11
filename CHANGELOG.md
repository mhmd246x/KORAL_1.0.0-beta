# Changelog

## 1.0.0-beta.4 — 2026-12-11
- Added a bounded, permission-restricted local Agent event queue for transient network/server failures.
- Added `koral-agent flush` to deliver queued events using stable event IDs.
- Tightened Agent HTTPS URL validation; embedded URL credentials are rejected.
- Replaced the beta.4 distribution license with a proprietary license and explicit Muhammed Koç copyright/ownership notice.
- Clarified that beta.3's previously distributed MIT license is not retroactively changed.
- PostgreSQL live integration, Docker execution, real mTLS handshake, central user sessions/RBAC, certificate lifecycle, immutable external audit storage, and independent security review remain outstanding.

# Changelog

## 1.0.0-beta.3

- Added optional Linux Central Server API backed by PostgreSQL.
- Added administrator-token protected device enrollment, listing, and revocation endpoints.
- Added device-token authenticated heartbeat and idempotent event ingestion endpoints.
- Added mandatory server-side TLS and mutual TLS client-certificate verification in the server launcher.
- Added outbound-only Agent enrollment, heartbeat, and event submission client with CA validation and restrictive local config permissions.
- Added Docker Compose deployment example for PostgreSQL and the Central Server.
- Added central API authentication/device-flow tests. PostgreSQL runtime integration remains to be validated against a real PostgreSQL instance.
- Clarified that central API admin-token authorization is not yet integrated with the local viewer/analyst/admin user database.

## 1.0.0-beta.2

- Added bounded, read-only SENTINEL process polling with change observations and graceful stop support.
- Added per-interface address inventory using Linux iproute2 or optional psutil.
- Added deterministic same-source temporal event correlation.
- Added additive SQLite schema v2 for users, devices, approval requests, and audit events.
- Added PBKDF2 password verification, role checks, one-time device enrollment tokens, device revocation, approval review, and audit querying.
- Added Enterprise CLI flows with interactive password prompts and first-admin bootstrap restriction.
- Updated backup validation for schema v2 and expanded regression coverage.
- Clarified that local device records are not remote multi-computer management and that audit rows are not tamper-proof.

## 1.0.0-beta.1

- Preserved the v0.2 module layout and additive SQLite schema migration.
- Hardened configuration validation and atomic config writes.
- Added validation and staged replacement for database restore, including a pre-restore safety backup.
- Improved forensic baselines to detect added files and reject path traversal.
- Corrected process inventory counting and clarified snapshot-only behavior.
- Expanded module registry and made import-only health scope explicit.
- Added migration, configuration, backup/restore, forensic and CLI regression tests.
- Preserved the inherited MIT license notice pending contributor-rights review.
