# evvault

evvault is an embedded Python credential store for named entries and bundles. Each bundle member refers to a specific entry and version. Values and bundle membership can be edited, and a read uses the current values and grants in one SQLite transaction.

## Installation and maintenance

Install the package with `python -m pip install .` on Python 3.13 or later. Copy the [settings example](src/evvault/settings.ini.example) to an instance directory. The database and key paths are relative to that file. Provision their private parent directories before setup.

```sh
python -m evvault.cli keygen --destination /instance/private/vault.key
python -m evvault.cli init --settings /instance/vault.ini --operator initial-setup
python -m evvault.cli verify --settings /instance/vault.ini
```

The CLI also provides `backup` and `rotate-key`. Keep a database backup paired with its matching key. Use `python -m evvault.cli COMMAND --help` for the required arguments.

## Embedding the service

Open the configured key with `VaultCipher.from_file`, open the database with `VaultStore.open`, and pass both to `VaultService(store=..., cipher=..., access=...)`. Construct `VaultAccess` with three host collaborators.

| Collaborator | Contract |
| --- | --- |
| Subject resolver | `resolveCurrent(user_id)` returns an Evessa `SubjectSet` for the active user and their current groups. An inactive or unknown user raises `AccessDenied`. |
| Principal directory | `require(subjects)` validates grant recipients. `group_users(group_id, offset=..., limit=...)` pages through active users for grant-impact reporting. |
| Application policy | `require(actor, permission)` authorises creation of entries and bundles. The authenticated actor carries its user UUID in `subject`. |

For a user's operation, `get_bundle_version` resolves metadata and `use_bundle` returns authorised values. Execution reads use an `ExecutionCaller` constructed by the trusted host from the recorded job, initiating user and pipeline. Vault checks both identities separately on the bundle and each requested entry. Pipeline grants support the `use` action. Each read checks its grants before decryption.

The library uses Evessa's shared subject types, Pydewo's private-file helpers, and `cryptography`. Storage, transactions, grant evaluation, encryption, mutation audit and maintenance live here. [Service](src/evvault/service.py) · [Access](src/evvault/access.py)

Run `python -m unittest discover -s tests` after installation.
