"""SQLite persistence and scoped transactions. Secret values arrive encrypted."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

from evauth.errors import EvauthError
from sqlalchemy.exc import SQLAlchemyError
from evessa.contrib.authorisation.subjects import Subject
from pydewo.agent.lib.instance_files import validate_private_directory
from pydewo.agent.lib.private_files import create_private_file, open_private_file

from .grants import VaultGrants
from .models import (Resource, ResourceGrant, Member, VaultAction, VaultConfigurationError, VaultConflict,
                     VaultIntegrityError, VaultKind, VaultNotFound, VaultRecord, VaultStorageError,
                     VersionRecord, validate_operator)


SCHEMA_VERSION = 3
BUSY_TIMEOUT_SECONDS = 3
TABLES = {VaultKind.ENTRY: ('vault_entries', 'entry'), VaultKind.BUNDLE: ('vault_bundles', 'bundle')}
PENDING_GRANTS = '''CREATE TABLE vault_pending_grants (
    resource_id TEXT PRIMARY KEY NOT NULL, kind TEXT NOT NULL,
    change_id TEXT NOT NULL, assignments TEXT NOT NULL)'''
AUTH_BINDING = 'CREATE TABLE vault_auth_binding (id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL)'


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def schema_statements():
    yield 'CREATE TABLE vault_meta (id INTEGER PRIMARY KEY CHECK(id=1), vault_id TEXT NOT NULL UNIQUE, key_check BLOB NOT NULL)'
    for kind, (table, prefix) in TABLES.items():
        yield f'''CREATE TABLE {table} (
            id TEXT PRIMARY KEY NOT NULL, {prefix}_name TEXT NOT NULL UNIQUE,
            {prefix}_description TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL)'''
        value = ', ciphertext BLOB NOT NULL' if kind == VaultKind.ENTRY else ''
        yield f'''CREATE TABLE vault_{prefix}_versions (
            {prefix}_id TEXT NOT NULL REFERENCES {table}(id), version INTEGER NOT NULL CHECK(version>0),
            revision INTEGER NOT NULL CHECK(revision>0), created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            {value}, PRIMARY KEY({prefix}_id, version))'''
    yield PENDING_GRANTS
    yield AUTH_BINDING
    yield '''CREATE TABLE vault_bundle_members (
        bundle_id TEXT NOT NULL, bundle_version INTEGER NOT NULL, member_name TEXT NOT NULL,
        entry_id TEXT NOT NULL, entry_version INTEGER NOT NULL,
        PRIMARY KEY(bundle_id,bundle_version,member_name),
        FOREIGN KEY(bundle_id,bundle_version) REFERENCES vault_bundle_versions(bundle_id,version),
        FOREIGN KEY(entry_id,entry_version) REFERENCES vault_entry_versions(entry_id,version))'''
    yield 'CREATE INDEX member_entry ON vault_bundle_members(entry_id,entry_version)'
    yield '''CREATE TABLE vault_audit (
        id INTEGER PRIMARY KEY, occurred_at TEXT NOT NULL, actor_kind TEXT NOT NULL,
        actor_id TEXT NOT NULL, operation TEXT NOT NULL, resource_kind TEXT NOT NULL,
        resource_id TEXT NOT NULL, version INTEGER, details_json TEXT NOT NULL)'''
    yield 'CREATE INDEX audit_resource ON vault_audit(resource_kind,resource_id,id)'


@dataclass(frozen=True, repr=False)
class StoredValue:
    member: Member
    ciphertext: bytes


class VaultTransaction:
    def __init__(self, connection, authorization=None):
        self._connection = connection
        self.authorization = authorization
        self.pending_grants = {}
        self._caller_codes = {}

    def get_record(self, resource: Resource) -> VaultRecord:
        table, prefix = TABLES[VaultKind(resource.kind)]
        row = self._connection.execute(f'SELECT * FROM {table} WHERE id=?', (resource.identifier,)).fetchone()
        if row is None:
            raise VaultNotFound('Vault object not found.')
        return VaultRecord(resource, row[f'{prefix}_name'], row[f'{prefix}_description'], row['revision'])

    def bundle_summaries(self, identifiers, offset=0, limit=-1):
        if not identifiers:
            return ()
        rows = self._connection.execute('''SELECT id,bundle_name,bundle_description,revision
            FROM vault_bundles WHERE id IN (SELECT value FROM json_each(?))
            ORDER BY bundle_name LIMIT ? OFFSET ?''', (json.dumps(tuple(identifiers)), limit, offset))
        return tuple(VaultRecord(Resource(VaultKind.BUNDLE, row[0]), row[1], row[2], row[3]) for row in rows)

    def find_record(self, kind: VaultKind, name: str) -> VaultRecord:
        table, prefix = TABLES[kind]
        row = self._connection.execute(f'SELECT id FROM {table} WHERE {prefix}_name=?', (name,)).fetchone()
        if row is None:
            raise VaultNotFound('Vault object not found.')
        return self.get_record(Resource(kind, row['id']))

    def list_records(self, kind, subjects, offset, limit):
        table, prefix = TABLES[kind]
        identifiers = self.authorization.visible_ids(subjects, kind)
        rows = self._connection.execute(f'''SELECT * FROM {table}
            WHERE id IN (SELECT value FROM json_each(?))
            ORDER BY {prefix}_name LIMIT ? OFFSET ?''', (json.dumps(identifiers), limit, offset)).fetchall()
        return tuple(VaultRecord(Resource(kind, r['id']), r[f'{prefix}_name'],
                                 r[f'{prefix}_description'], r['revision']) for r in rows)

    def create_record(self, kind, name, description):
        table, prefix = TABLES[kind]
        identifier, now = str(uuid4()), timestamp()
        self._connection.execute(f'INSERT INTO {table} VALUES (?,?,?,?,?,?)',
                                 (identifier, name, description, 1, now, now))
        return VaultRecord(Resource(kind, identifier), name, description, 1)

    def edit_record(self, resource, description, expected_revision):
        table, prefix = TABLES[VaultKind(resource.kind)]
        changed = self._connection.execute(f'''UPDATE {table} SET {prefix}_description=?,
            revision=revision+1, updated_at=? WHERE id=? AND revision=?''',
            (description, timestamp(), resource.identifier, expected_revision)).rowcount
        if not changed:
            raise VaultConflict('The object changed; reload before saving.')
        return self.get_record(resource)

    def add_version(self, resource, version, ciphertext=None):
        _, prefix = TABLES[VaultKind(resource.kind)]
        now = timestamp()
        values = (resource.identifier, version, 1, now, now)
        if resource.kind == VaultKind.ENTRY:
            values += (ciphertext,)
        placeholders = ','.join('?' for _ in values)
        self._connection.execute(f'INSERT INTO vault_{prefix}_versions VALUES ({placeholders})', values)

    def version(self, resource, version):
        _, prefix = TABLES[VaultKind(resource.kind)]
        row = self._connection.execute(f'''SELECT version,revision FROM vault_{prefix}_versions
            WHERE {prefix}_id=? AND version=?''', (resource.identifier, version)).fetchone()
        if row is None:
            raise VaultNotFound('Vault version not found.')
        return VersionRecord(*row)

    def versions(self, resource, offset, limit):
        _, prefix = TABLES[VaultKind(resource.kind)]
        return tuple(VersionRecord(*r) for r in self._connection.execute(f'''
            SELECT version,revision FROM vault_{prefix}_versions WHERE {prefix}_id=?
            ORDER BY version LIMIT ? OFFSET ?''', (resource.identifier, limit, offset)))

    def version_revisions(self, resource):
        _, prefix = TABLES[VaultKind(resource.kind)]
        return dict(self._connection.execute(f'SELECT version,revision FROM vault_{prefix}_versions WHERE {prefix}_id=?',
                                            (resource.identifier,)))

    def replace_value(self, resource, version, ciphertext, expected_revision):
        changed = self._connection.execute('''UPDATE vault_entry_versions SET ciphertext=?,
            revision=revision+1,updated_at=? WHERE entry_id=? AND version=? AND revision=?''',
            (ciphertext, timestamp(), resource.identifier, version, expected_revision)).rowcount
        if not changed:
            raise VaultConflict('The entry version changed; reload before saving.')

    def values(self, bundle_id, version, member=None):
        parameters = (bundle_id, version)
        condition = ''
        if member is not None:
            condition = ' AND m.member_name=?'
            parameters += (member,)
        rows = self._connection.execute(f'''SELECT m.member_name,m.entry_id,m.entry_version,v.ciphertext
            FROM vault_bundle_members m JOIN vault_entry_versions v
            ON v.entry_id=m.entry_id AND v.version=m.entry_version
            WHERE m.bundle_id=? AND m.bundle_version=?{condition} ORDER BY m.member_name''', parameters)
        return tuple(StoredValue(Member(r[0], r[1], r[2]), r[3]) for r in rows)

    def members(self, bundle_id, version):
        return tuple(Member(*r) for r in self._connection.execute('''SELECT member_name,entry_id,entry_version
            FROM vault_bundle_members WHERE bundle_id=? AND bundle_version=? ORDER BY member_name''',
            (bundle_id, version)))

    def entry_names(self, identifiers):
        if not identifiers:
            return {}
        placeholders = ','.join('?' for _ in identifiers)
        return dict(self._connection.execute(
            f'SELECT id,entry_name FROM vault_entries WHERE id IN ({placeholders})', tuple(identifiers)))

    def existing_entry_versions(self, pairs):
        if not pairs:
            return set()
        placeholders = ','.join('(?,?)' for _ in pairs)
        values = tuple(value for pair in pairs for value in pair)
        return {tuple(row) for row in self._connection.execute(f'''SELECT entry_id,version
            FROM vault_entry_versions WHERE (entry_id,version) IN (VALUES {placeholders})''', values)}

    def entry_value(self, entry_id, version):
        row = self._connection.execute('SELECT ciphertext FROM vault_entry_versions WHERE entry_id=? AND version=?',
                                       (entry_id, version)).fetchone()
        if row is None:
            raise VaultNotFound('Vault version not found.')
        return row[0]

    def replace_members(self, resource, version, members, expected_revision):
        changed = self._connection.execute('''UPDATE vault_bundle_versions SET revision=revision+1,updated_at=?
            WHERE bundle_id=? AND version=? AND revision=?''',
            (timestamp(), resource.identifier, version, expected_revision)).rowcount
        if not changed:
            raise VaultConflict('The bundle version changed; reload before saving.')
        self.insert_members(resource, version, members, replace=True)

    def insert_members(self, resource, version, members, *, replace=False):
        if replace:
            self._connection.execute('DELETE FROM vault_bundle_members WHERE bundle_id=? AND bundle_version=?',
                                     (resource.identifier, version))
        self._connection.executemany('INSERT INTO vault_bundle_members VALUES (?,?,?,?,?)',
            ((resource.identifier, version, m.name, m.entry_id, m.entry_version) for m in members))

    def grants(self, resources, *, inherited=True, caller=None):
        resources = set(resources)
        stored = [r for r in resources if r.identifier not in self.pending_grants]
        if caller is None:
            result = self.authorization.grants(stored, inherited=inherited)
        else:
            # One effective permission snapshot per caller for this operation.
            if caller not in self._caller_codes:
                self._caller_codes[caller] = self.authorization.codes(caller, 'vault.')
            result = self.authorization.caller_grants(stored, caller, self._caller_codes[caller])
        for resource in resources:
            result.extend(self.pending_grants.get(resource.identifier, ()))
        return tuple(result)

    def replace_grants(self, resource, grants, *, previous=None):
        before = set(self.grants((resource,), inherited=False) if previous is None else previous)
        after = set(grants)
        changes = self.authorization.changes(after - before, before - after)
        self._connection.execute('INSERT INTO vault_pending_grants VALUES (?,?,?,?)',
                                 (resource.identifier, resource.kind, str(uuid4()), json.dumps(changes)))
        self.pending_grants[resource.identifier] = tuple(grants)

    def dependent_bundles(self, entry_id, offset, limit):
        return tuple((r[0], r[1]) for r in self._connection.execute('''SELECT DISTINCT bundle_id,bundle_version
            FROM vault_bundle_members WHERE entry_id=? ORDER BY bundle_id,bundle_version LIMIT ? OFFSET ?''',
            (entry_id, limit, offset)))

    def audit(self, actor_id, operation, resource, version, details, *, actor_kind='user'):
        self._connection.execute('''INSERT INTO vault_audit
            (occurred_at,actor_kind,actor_id,operation,resource_kind,resource_id,version,details_json)
            VALUES (?,?,?,?,?,?,?,?)''', (timestamp(), actor_kind, actor_id, operation,
            resource.kind, resource.identifier, version, json.dumps(details, sort_keys=True)))

    def audit_records(self, resource, offset, limit):
        return tuple(dict(row) for row in self._connection.execute('''SELECT * FROM vault_audit
            WHERE resource_kind=? AND resource_id=? ORDER BY id DESC LIMIT ? OFFSET ?''',
            (resource.kind, resource.identifier, limit, offset)))

    def rotate_key(self, vault_id, old_cipher, new_cipher, operator):
        row = self._connection.execute('SELECT vault_id,key_check FROM vault_meta WHERE id=1').fetchone()
        old_cipher.verify_key(row['vault_id'], row['key_check'])
        cursor = self._connection.execute('SELECT entry_id,version,ciphertext FROM vault_entry_versions')
        for row in cursor:
            value = old_cipher.decrypt_value(vault_id, row[0], row[1], row[2])
            encrypted = new_cipher.encrypt_value(vault_id, row[0], row[1], value)
            self._connection.execute('UPDATE vault_entry_versions SET ciphertext=? WHERE entry_id=? AND version=?',
                                     (encrypted, row[0], row[1]))
        self._connection.execute('UPDATE vault_meta SET key_check=? WHERE id=1', (new_cipher.key_check(vault_id),))
        self.audit(operator, 'rotate_key', Resource('vault', vault_id), None, {}, actor_kind='operator')


class VaultStore:
    """A database handle without a retained connection or encryption key."""
    def __init__(self, path: Path, vault_id: str):
        self.path = path
        self.vault_id = vault_id
        self.authorization = None

    def bind_auth(self, auth, *, user_key=str, initialize=False):
        grants = VaultGrants(auth, self.vault_id, user_key=user_key)
        connection = self._connect(self.path)
        try:
            if initialize:
                connection.execute('BEGIN IMMEDIATE')
            row = connection.execute('SELECT binding FROM vault_auth_binding WHERE id=1').fetchone()
            if row is None:
                if not initialize:
                    raise VaultConfigurationError('Vault has no EV Auth binding. Check the instance configuration and provisioning.')
                binding = grants.initialize()
                connection.execute('INSERT INTO vault_auth_binding VALUES (1,?)', (binding,))
            else:
                grants.verify(row['binding'])
            connection.commit()
        except (EvauthError, SQLAlchemyError) as error:
            raise VaultConfigurationError('Cannot open this Vault’s grant directory in the configured evauth database.') from error
        finally:
            connection.close()
        self.authorization = grants
        return self

    @staticmethod
    def _connect(path):
        connection = sqlite3.connect(path.as_uri() + '?mode=rw', uri=True,
                                     timeout=BUSY_TIMEOUT_SECONDS, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute('PRAGMA foreign_keys=ON')
        return connection

    @classmethod
    def initialize(cls, path: Path, cipher, *, operator: str, auth=None, user_key=str):
        validate_operator(operator)
        validate_private_directory(path.parent)
        create_private_file(path, b'')
        connection = cls._connect(path)
        try:
            if connection.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise VaultStorageError('Cannot enable the vault WAL journal.')
            connection.execute('BEGIN IMMEDIATE')
            for statement in schema_statements():
                connection.execute(statement)
            vault_id = str(uuid4())
            connection.execute('INSERT INTO vault_meta VALUES (1,?,?)', (vault_id, cipher.key_check(vault_id)))
            connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            VaultTransaction(connection).audit(operator, 'initialize', Resource('vault', vault_id), None,
                                                {'schema': SCHEMA_VERSION}, actor_kind='operator')
            connection.commit()
        except BaseException:
            connection.rollback()
            # Preserve the failed artifact for the operator; never delete or replace existing state.
            raise
        finally:
            connection.close()
        store = cls(path, vault_id)
        return store if auth is None else store.bind_auth(auth, user_key=user_key, initialize=True)

    @classmethod
    def open(cls, path: Path, cipher):
        validate_private_directory(path.parent)
        with open_private_file(path):
            pass
        connection = cls._connect(path)
        try:
            version = connection.execute('PRAGMA user_version').fetchone()[0]
            if version != SCHEMA_VERSION:
                raise VaultIntegrityError('Unsupported vault schema; no automatic migration will be attempted.')
            row = connection.execute('SELECT vault_id,key_check FROM vault_meta WHERE id=1').fetchone()
            if row is None:
                raise VaultIntegrityError('The vault key check is missing.')
            cipher.verify_key(row['vault_id'], row['key_check'])
            expected = {'vault_meta', 'vault_entries', 'vault_entry_versions', 'vault_bundles',
                        'vault_bundle_versions', 'vault_bundle_members', 'vault_audit',
                        'vault_pending_grants', 'vault_auth_binding'}
            tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not expected <= tables:
                raise VaultIntegrityError('The vault schema is incomplete.')
            return cls(path, row['vault_id'])
        except sqlite3.DatabaseError:
            raise VaultIntegrityError('Cannot read the vault schema.') from None
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, write=False):
        connection = self._connect(self.path)
        try:
            while True:
                connection.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
                if (self.authorization is None or not connection.execute(
                        'SELECT 1 FROM vault_pending_grants LIMIT 1').fetchone()):
                    break
                connection.rollback()
                self._publish_pending(connection)
            if not write:
                connection.execute('PRAGMA query_only=ON')
            transaction = VaultTransaction(connection, self.authorization)
            yield transaction
            connection.commit()
            if transaction.pending_grants:
                self._publish_pending(connection)
        except sqlite3.IntegrityError:
            connection.rollback()
            raise VaultConflict('A vault name, version or reference conflicts with current data.') from None
        except sqlite3.DatabaseError:
            connection.rollback()
            raise VaultStorageError('The Vault database is unavailable. Reload before retrying the operation.') from None
        except (EvauthError, SQLAlchemyError) as error:
            connection.rollback()
            raise VaultStorageError('The configured evauth grant database is unavailable.') from error
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _publish_pending(self, connection):
        """Complete committed edits before authorising another read, including after a crash."""
        connection.execute('BEGIN IMMEDIATE')
        try:
            rows = connection.execute('SELECT * FROM vault_pending_grants ORDER BY rowid')
            for row in rows:
                resource = Resource(VaultKind(row['kind']), row['resource_id'])
                self.authorization.publish(resource, json.loads(row['assignments']), row['change_id'])
                connection.execute('DELETE FROM vault_pending_grants WHERE resource_id=?', (row['resource_id'],))
            connection.commit()
        except (EvauthError, SQLAlchemyError, ValueError) as error:
            connection.rollback()
            raise VaultStorageError('Vault has a pending permission change. Restore access to its '
                                    'configured evauth database and retry to finish it.') from error
        except BaseException:
            connection.rollback()
            raise

    def check_key(self, cipher):
        connection = self._connect(self.path)
        try:
            row = connection.execute('SELECT vault_id,key_check FROM vault_meta WHERE id=1').fetchone()
            if row is None or row['vault_id'] != self.vault_id:
                raise VaultIntegrityError('The vault identity changed; reopen the store.')
            cipher.verify_key(self.vault_id, row['key_check'])
        finally:
            connection.close()

    def verify(self, cipher):
        connection = self._connect(self.path)
        try:
            connection.execute('BEGIN')
            if connection.execute('PRAGMA quick_check').fetchone()[0] != 'ok' or connection.execute('PRAGMA foreign_key_check').fetchone():
                raise VaultIntegrityError('The vault failed its integrity check.')
            row = connection.execute('SELECT vault_id,key_check FROM vault_meta WHERE id=1').fetchone()
            cipher.verify_key(row['vault_id'], row['key_check'])
            count = 0
            for value in connection.execute('SELECT entry_id,version,ciphertext FROM vault_entry_versions'):
                cipher.decrypt_value(self.vault_id, value[0], value[1], value[2])
                count += 1
            return count
        finally:
            connection.close()

    def backup(self, destination: Path, cipher):
        validate_private_directory(destination.parent)
        create_private_file(destination, b'')
        source = self._connect(self.path)
        target = self._connect(destination)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        return VaultStore.open(destination, cipher).verify(cipher)

    def rotate_key(self, old_cipher, new_cipher, *, operator: str):
        validate_operator(operator)
        with self.transaction(write=True) as transaction:
            transaction.rotate_key(self.vault_id, old_cipher, new_cipher, operator)
