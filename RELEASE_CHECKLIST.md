# Release Checklist — KORAL 1.0.0-beta.4

## Included in beta.4
- [x] Beta.3 central API and outbound Agent prototype retained.
- [x] Bounded local Agent event queue for transient network/server errors.
- [x] Manual queue flush command with stable event IDs.
- [x] Stricter HTTPS URL validation.
- [x] Explicit Muhammed Koç copyright and proprietary beta.4 license.

## Still required before a controlled pilot
- [ ] Live PostgreSQL 16 integration and migration tests.
- [ ] Docker Compose deployment, restart, backup and restore tests.
- [ ] Real mTLS trust, wrong-CA and expired-certificate validation.
- [ ] Centralized user accounts, sessions and viewer/analyst/admin authorization.
- [ ] Agent background service, retry scheduler, queue locking and shutdown behavior.
- [ ] Certificate issuance, rotation and revocation lifecycle.
- [ ] External append-only/immutable audit export.
- [ ] API rate limiting, request-size limits, metrics and alerting.
- [ ] Dependency, secret-handling, PostgreSQL privilege and container hardening review.
- [ ] Upgrade/rollback testing with preserved data.
- [ ] Independent security review and multi-host end-to-end test.

## Environment limitation
The build environment has no Docker, PostgreSQL client/server, or psycopg driver. These checks cannot be honestly marked complete here.
