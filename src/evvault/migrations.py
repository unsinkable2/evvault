"""Offline operations for the version-1 access reset on a prepared SQLite copy."""
from evessa.contrib.authorisation.subjects import Subject

from .models import Resource, ResourceGrant, VaultAction, validate_id, validate_operator
from .storage import TABLES, VaultTransaction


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
