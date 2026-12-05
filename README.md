# evvault

evvault is an embedded Python credential store for named entries and bundles. A bundle pins each member to an entry version. Vault stores the encrypted values, membership and entry grants. The host's configured evauth database stores bundle permissions.

## Installation and maintenance

Install the package with `python -m pip install .` on Python 3.13 or later. Copy the [settings example](src/evvault/settings.ini.example) to an instance directory. The database and key paths are relative to that file. Provision their private parent directories before setup.

```sh
python -m evvault.cli keygen --destination /instance/private/vault.key
python -m evvault.cli init --settings /instance/vault.ini --operator initial-setup
python -m evvault.cli verify --settings /instance/vault.ini
```

The CLI also provides `backup` and `rotate-key`. For a recoverable instance, back up the Vault and the configured evauth database at the same maintenance point and retain the matching encryption key separately.

## Embedding the service

During setup, call `evauth.init_database(settings)` with the host's configured authorization settings. Open the Vault with its key, then call `evvault.migrations.migrate_bundle_grants(store, auth, operator=...)` using that database's `AuthManager`. This enrolls a new store or imports existing bundle grants while the host is stopped. For an existing store, back up both databases first. Each subsequent startup uses `VaultStore.open(path, cipher).bind_auth(auth)`. Hosts whose user table uses a different physical UUID representation supply the same `user_key` converter at setup and startup.

Pass the bound store and cipher to `VaultService(store=..., cipher=..., access=...)`. Construct `VaultAccess` with three host collaborators.

| Collaborator | Contract |
| --- | --- |
| Subject resolver | `resolveCurrent(user_id)` returns an Evessa `SubjectSet` for the active user and their current groups. An inactive or unknown user raises `AccessDenied`. |
| Principal directory | `require(subjects)` validates grant recipients. `group_users(group_id, offset=..., limit=...)` pages through active users for grant-impact reporting. |
| Application policy | `require(actor, permission)` authorises creation of entries and bundles. The authenticated actor carries its user UUID in `subject`. |

With an authenticated caller bound by `with auth.as_user(user_id):`, `service.getUserVisibleBundles()` returns every visible summary in name order. Vault filters the caller's cached `vault.bundle.` codes for a canonical bundle UUID and the exact `.view` action, then fetches the matching metadata. The portal can also bind its existing request permission cache with `UserAuthManager.bind(provider)`.

Human bundle `view` permits listing, use and reveal. The migration maps existing user and group `view`, `use` and `reveal` grants to that action. Each requested entry still requires `use` for consumption or `reveal` for plaintext display. Execution reads also require an independent pipeline `use` grant on the bundle and each requested entry. Each read checks these permissions before decryption.

Bundle grant edits persist a pending change and its audit together in Vault. Vault publishes the assignments to evauth before returning success. After interruption, the next operation completes the pending change using the same change ID. Restore both databases together to recover matching grant and audit history.

The library uses Evessa's shared subject types, Pydewo's private-file helpers, and `cryptography`. Storage, transactions, grant evaluation, encryption, mutation audit and maintenance live here. [Service](src/evvault/service.py) · [Access](src/evvault/access.py)

Run `python -m unittest discover -s tests` after installation.
