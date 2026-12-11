# KORAL 1.0.0-beta.4 — Test Results

## Automated tests

- Environment: Linux container, Python 3.13.
- Test command: `PYTHONPATH=. pytest -q`.
- Command: `PYTHONPATH=. pytest -q` — **23 passed**.
- The suite includes the beta.3 regression tests plus Agent offline-queue persistence/flush and HTTPS URL validation tests.
- Compile check: `python -m compileall -q koral tests`.
- Wheel build completed successfully (`koral_defense-1.0.0b4-py3-none-any.whl`).
- Isolated wheel installation succeeded; `koral-server --help` and `koral-agent --help` succeeded.

## Not performed / release limitations

- No PostgreSQL server or psycopg driver was available in the build environment; live PostgreSQL integration is not verified.
- Docker and Docker Compose are not installed in the build environment; deployment, restart, backup and restore were not executed.
- No real TLS/mTLS handshake, wrong-CA/expired-certificate test, or certificate rotation/revocation test was performed.
- Centralized user accounts, user sessions and viewer/analyst/admin API authorization are not implemented; the central API still uses a bootstrap administrator token.
- Agent queue is bounded and durable between CLI invocations but has no background service, timed retry scheduler or cross-process locking.
- Audit rows remain in the same PostgreSQL database and are not immutable against a database administrator.
- No independent security audit or production certification has been performed.

## Release status

`1.0.0-beta.4` is an early defensive monitoring beta. It is not production-certified. Test only in an isolated, authorized lab.
