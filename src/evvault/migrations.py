"""Offline migrations for the historic access reset and the evauth bundle grant directory."""
from contextlib import closing
import json
from uuid import uuid4

from evessa.contrib.authorisation.subjects import Subject

from .bundle_grants import BundleGrants
from .models import Resource, ResourceGrant, VaultAction, VaultKind, bundle_permission, validate_id, validate_operator
from .storage import AUTH_BINDING, PENDING_BUNDLE_GRANTS, SCHEMA_VERSION, TABLES, VaultTransaction


def check_grant_reset_schema(db):
    if db.execute('PRAGMA user_version').fetchone()[0] != 1:
        raise ValueError('Unexpected Vault schema.')


def reset_copy_grants(db, administrator_id, operator, *, audit_operation):
    """Reset human grants on a copy using the caller's write transaction."""
    validate_operator(operator)
    validate_operator(audit_operation)
    if not db.in_transaction:
        raise ValueError('The grant reset requires a caller-owned transaction.')
    check_grant_reset_schema(db)
    admin = Subject('user', validate_id(str(administrator_id)))
    changed = 0
    tx = VaultTransaction(db)
    for kind, (table, _) in TABLES.items():
        for entry in db.execute('SELECT id FROM ' + table + ' ORDER BY id'):
            resource = Resource(kind, entry['id'])
            previous = tx.grants((resource,))
            grants = tuple(g for g in previous if g.subject.kind == 'pipeline') + tuple(
                ResourceGrant(resource, admin, action) for action in VaultAction)
            if set(grants) == set(previous):
                continue
            record = tx.get_record(resource)
            updated = tx.edit_record(resource, record.description, record.revision)
            tx.replace_grants(resource, grants)
            if set(tx.grants((resource,))) != set(grants):
                raise ValueError('Prepared Vault grants differ from the requested grants.')
            tx.audit(operator, audit_operation, resource, None,
                     {'administrator': admin.identifier, 'before_revision': record.revision,
                      'after_revision': updated.revision}, actor_kind='operator')
            changed += 1
    return changed


def verify_grant_reset_rows(db, original_tables, compare_rows):
    """Compare the pre-reset rows with the copy using the host's SQLite multiset comparison."""
    for table in original_tables:
        if table == 'vault_audit':
            compare_rows(db, table, append_only=True)
        elif table in ('vault_entry_grants', 'vault_bundle_grants'):
            compare_rows(db, table, where="WHERE subject_kind='pipeline'")
        elif table in ('vault_entries', 'vault_bundles'):
            prefix = 'entry' if table == 'vault_entries' else 'bundle'
            compare_rows(db, table, f'id,{prefix}_name,{prefix}_description,created_at')
        else:
            compare_rows(db, table)


def migrate_bundle_grants(store, auth, *, operator, user_key=str):
    """Migrate an offline Vault to the configured evauth database and resume interrupted publication."""
    validate_operator(operator)
    target = BundleGrants(auth, store.vault_id, user_key=user_key)
    with closing(store._connect(store.path)) as connection:
        connection.execute('BEGIN IMMEDIATE')
        try:
            version = connection.execute('PRAGMA user_version').fetchone()[0]
            if version == 1:
                connection.execute(PENDING_BUNDLE_GRANTS)
                connection.execute(AUTH_BINDING)
                old = VaultTransaction(connection)
                count = 0
                for row in connection.execute('SELECT id,revision FROM vault_bundles ORDER BY id'):
                    resource = Resource(VaultKind.BUNDLE, row['id'])
                    grants = old.grants((resource,))
                    assignments = sorted({(g.subject.kind, g.subject.identifier, str(bundle_permission(g.action, g.subject.kind)))
                                          for g in grants})
                    connection.execute('INSERT INTO vault_pending_bundle_grants VALUES (?,?,?,?)',
                        (row['id'], row['revision'], str(uuid4()), json.dumps({'add': assignments, 'remove': []})))
                    count += 1
                with target.editor.preview():
                    target.editor.initialize()
                    for row in connection.execute('SELECT * FROM vault_pending_bundle_grants'):
                        target.publish(row['bundle_id'], json.loads(row['assignments']), row['revision'], row['change_id'])
                connection.execute('INSERT INTO vault_auth_binding VALUES (1,?)', (target.editor.initialize(),))
                connection.execute('DROP TABLE vault_bundle_grants')
                connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
                old.audit(operator, 'migrate_bundle_grants', Resource('vault', store.vault_id), None,
                          {'bundles': count, 'schema': SCHEMA_VERSION}, actor_kind='operator')
            elif version != SCHEMA_VERSION:
                raise ValueError('Unsupported vault schema for the bundle grant migration.')
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
    store.version = SCHEMA_VERSION
    store.bind_auth(auth, user_key=user_key, initialize=True)
    with store.transaction():
        pass  # Publish every committed assignment before reporting completion.
