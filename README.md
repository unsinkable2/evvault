# evvault

evvault is an embedded Python credential store for named entries and bundles. A bundle pins each member to an entry version. Vault stores the encrypted values, membership and audit events. EV Auth stores entry and bundle grants.

## Installation and maintenance

Install the package with `python -m pip install .` on Python 3.13 or later. Copy the [settings example](src/evvault/settings.ini.example) to an instance directory. The database and key paths are relative to that file. Provision their private parent directories before setup.

```sh
python -m evvault.cli keygen --destination /instance/private/vault.key
python -m evvault.cli init --settings /instance/vault.ini --operator initial-setup
python -m evvault.cli verify --settings /instance/vault.ini
```

The CLI also provides `backup` and `rotate-key`. For a recoverable instance, back up the Vault and the configured evauth database at the same maintenance point and retain the matching encryption key separately.

## Embedding the service

Initialize EV Auth with `evauth.initial_setup(settings_path)` and register principals before granting access. For a new Vault, call `store.bind_auth(auth, initialize=True)` once. Subsequent opens use `store.bind_auth(auth)`. Supply the same `user_key` converter at both stages if the host stores UUIDs differently. ModulePrime handles enrollment in its own initialization command.

Pass the bound store and cipher to `VaultService(store=..., cipher=..., access=...)`. Construct `VaultAccess` with three host collaborators.

| Collaborator | Contract |
| --- | --- |
| Subject resolver | `resolveCurrent(user_id)` returns an Evessa `SubjectSet` for the active user and their current groups. An inactive or unknown user raises `AccessDenied`. |
| Principal directory | `require(subjects)` validates grant recipients. `group_users(group_id, offset=..., limit=...)` pages through active users for grant-impact reporting. |
| Application policy | `require(actor, permission)` authorises creation of entries and bundles. The authenticated actor carries its user UUID in `subject`. |

Pass an authenticated actor to `service.getUserVisibleBundles(actor)`. Human bundle `view` allows use and reveal subject to each entry's corresponding permission. For execution, the trusted host supplies the active runner and pipeline. The runner needs execute access to that pipeline. The pipeline needs use access to the bundle and each requested entry. Running a pipeline confers no direct reveal right.

Entry and bundle grant edits persist a pending change and its audit together in Vault. Vault publishes the assignments to evauth before returning success. After interruption, the next operation completes the pending change using the same change ID. Restore both databases together to recover matching grant and audit history.

The library uses Evessa's shared subject types, Pydewo's private-file helpers, and `cryptography`. Storage, transactions, grant evaluation, encryption, mutation audit and maintenance live here. [Service](src/evvault/service.py) · [Access](src/evvault/access.py)

Run `python -m unittest discover -s tests` after installation.
