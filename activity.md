# Development activity

## 2026-12-04T19:18:30+01:00 — Extract the credential store

On Linux `hp840g6`, `thomas` with Codex extracted evvault into its own installable repository. The package owns versioned entries and bundles, encryption, grant enforcement, SQLite maintenance and the Vault side of the offline access reset. Its tests supply a host directory. The host provides real users, membership and pipeline identities when embedding the service.

The standalone wheel reopened a disposable pre-extraction database with the original key and passed both user and pipeline reads with ModulePrime and Fleet absent. The final wheel suite ran 25 tests in 2.008 seconds, with 24 passes and one native-Windows ACL test skipped on Linux. In a disposable one-bundle grant lookup, the extracted service returned the same seven grant rows in two Vault SELECTs. The preceding implementation used three.
