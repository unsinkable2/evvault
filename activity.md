# Development activity

## 2026-12-04T19:18:30+01:00 — Extract the credential store

On Linux `hp840g6`, `thomas` with Codex extracted evvault into its own installable repository. The package owns versioned entries and bundles, encryption, grant enforcement, SQLite maintenance and the Vault side of the offline access reset. Its tests supply a host directory. The host provides real users, membership and pipeline identities when embedding the service.

The standalone wheel reopened a disposable pre-extraction database with the original key and passed both user and pipeline reads with ModulePrime and Fleet absent. The final wheel suite ran 25 tests in 2.008 seconds, with 24 passes and one native-Windows ACL test skipped on Linux. In a disposable one-bundle grant lookup, the extracted service returned the same seven grant rows in two Vault SELECTs. The preceding implementation used three.

## 2026-12-05T13:59:57+01:00 — Bundle visibility and migration to evauth

On Linux `hp840g6`, `thomas` with Codex implemented schema version 2. Vault imports existing bundle grants into the host's configured evauth store. Bundle view permits human listing, consumption and reveal, subject to each entry check. The migration validates all assignments before replacing the old table. Pending grant edits survive interruption, and a concurrent account-side revocation survives publication.

The Vault suite ran 31 tests on Linux. Thirty passed and the native Windows ACL test was skipped. A cached listing of 60 visible bundles out of 120 used one metadata query, one pending-change check and zero evauth queries per call across 100 runs. The median was 1.849 ms in this disposable SQLite fixture. [Pagination TODO](TODO.md)

## 2026-12-05T20:13:21+01:00 — Prepare the evvault checkout for Projects

On Linux `hp840g6`, Codex working as `thomas` verified the Git object database at `2de12ad` and updated the engineering standards link for a checkout alongside `engineering-standards`.

## 2026-12-10T22:40:31+01:00 — Align the EV Auth dependency

On Linux `hp840g6`, Codex working as `thomas` pinned EV Vault to `evauth==0.1.0.dev0` and verified that EV Vault, EVessa and ModulePrime Portal all require the exact version declared by the local EV Auth checkout. Runtime integration remains pending.

At 2026-12-26T15:26:35+01:00 on Linux hp840g6, Codex working as thomas implemented the principal-based EV Auth integration. Keep encrypted records and pending changes with their audit in Vault. Publish entry and bundle grants to EV Auth with protection against replay and principal reuse. Check runner execution and pipeline use independently. 30 tests passed and one Windows-specific test was skipped. Native Windows verification and final cleanup review remain pending.

At 2026-12-26T15:42:26+01:00 on Linux hp840g6, Codex working as thomas completed the principal migration cleanup. Removed the retired migration module and old version arguments. Bundle reads check the effective principal once across the bundle and its requested entries before decryption. Verified a pipeline role grant and subsequent revocation. The suite ran 32 tests in 15.4 seconds, with 31 passing and the native Windows key ACL test skipped on Linux. Native Windows verification remains pending.

At 2026-12-26T15:51:14+01:00 on Linux hp840g6, Codex working as thomas verified the current Vault sources on Windows hqnuc1 via SSH with Python 3.13.18. The native key ACL test passed independently and in the suite. The suite ran 32 tests in 15.051 seconds with 31 passing and only the POSIX permissions test skipped. That test passed on Linux. The disposable Windows workspace was removed.
