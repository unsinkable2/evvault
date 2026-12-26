"""EV Auth owns assignments. Vault keeps a retryable journal of committed grant edits."""
from uuid import UUID, uuid4

from sqlalchemy import Column, MetaData, Table, Text, select

from evessa.contrib.authorisation.subjects import Subject
from .models import (ResourceGrant, VaultAction, VaultConfigurationError, VaultKind,
                     HUMAN_BUNDLE_ACTIONS, validate_id)


# One row in the authorization database pairs it with this encrypted store.
class VaultGrants:
    def __init__(self, auth, vault_id, *, user_key):
        self.auth = auth
        self.vault_id = vault_id
        self.user_key = user_key
        name = auth.schema.describe_principals_table().name
        self.bindings = Table(f'{name}_vault_publications', MetaData(), Column("vault_id", Text, primary_key=True),
                              Column("binding", Text, nullable=False), Column("last_change", Text))
        self.match = self.bindings.c.vault_id == vault_id

    def initialize(self):
        binding = uuid4().hex
        with self.auth.engine.begin() as conn:
            self.bindings.create(conn, checkfirst=True)
            conn.execute(self.bindings.insert().values(vault_id=self.vault_id, binding=binding))
        return binding

    def verify(self, expected):
        with self.auth.engine.connect() as conn:
            if conn.scalar(select(self.bindings.c.binding).where(self.match)) != expected:
                raise VaultConfigurationError('Wrong authorization database for this Vault.')

    def can_execute(self, execution):
        return self.auth.has_permission('user', self.user_key(execution.user_id),
                                        f'pipeline.{execution.pipeline_id}.execute')

    def codes(self, subjects, prefix):
        subject, = [s for s in subjects.subjects if s.kind in ('user', 'pipeline')]
        key = self.user_key(subject.identifier) if subject.kind == 'user' else subject.identifier
        return self.auth.get_permissions_by_prefix(subject.kind, key, prefix)

    def visible_ids(self, subjects, kind):
        ids = set()
        for code in self.codes(subjects, f'{kind}.'):
            owner, _, action = code.rpartition('.')
            if action in VaultAction:
                try:
                    ids.add(validate_id(owner.removeprefix(f'{kind}.')))
                except ValueError:
                    continue
        return sorted(ids)

    @staticmethod
    def _resource_codes(resources):
        return {f'{r.kind}.{r.identifier}.{action}': (r, action)
                for r in resources for action in VaultAction}

    def caller_grants(self, resources, caller, effective):
        if not resources:
            return []
        codes = self._resource_codes(resources)
        subject, = [s for s in caller.subjects if s.kind in ('user', 'pipeline')]
        return [ResourceGrant(codes[c][0], subject, codes[c][1]) for c in effective if c in codes
                and (subject.kind != 'pipeline' or codes[c][1] == VaultAction.USE)]

    def grants(self, resources, *, inherited):
        if not resources:
            return []
        codes = self._resource_codes(resources)
        schema = self.auth.schema
        p = schema.describe_principals_table()
        direct = schema.describe_principal_permissions_table()
        query = select(p.c.type, p.c.reference_id, direct.c.permission_code).join(direct).where(
            direct.c.permission_code.in_(codes))
        if inherited:
            roles = schema.describe_principal_roles_table()
            grants = schema.describe_role_permissions_table()
            via_roles = (select(p.c.type, p.c.reference_id, grants.c.permission_code)
                         .select_from(p.join(roles).join(grants, grants.c.role_code == roles.c.role_code))
                         .where(grants.c.permission_code.in_(codes)))
            query = query.union(via_roles)
        result = []
        with self.auth.engine.connect() as conn:
            for kind, key, code in conn.execute(query.order_by('type', 'reference_id', 'permission_code')):
                resource, action = codes[code]
                if kind == 'user':
                    key = str(UUID(key))
                if kind == 'pipeline' and action != VaultAction.USE:
                    continue
                result.append(ResourceGrant(resource, Subject(kind, key), action))
        return result

    def changes(self, additions, removals):
        # Pin the internal identity so a retry cannot grant access to a reused code.
        rows = []
        for adding, grants in ((True, additions), (False, removals)):
            for grant in grants:
                kind, key = grant.subject.kind, grant.subject.identifier
                if kind == 'user':
                    key = self.user_key(key)
                identifier = self.auth.get_principal(kind, key)
                if identifier is None:
                    raise ValueError('Unregistered Vault recipient.')
                rows.append((adding, kind, key, identifier, grant.action))
        return rows

    def publish(self, resource, changes, change_id):
        prefix = f'{resource.kind}.{resource.identifier}.'
        table = self.auth.schema.describe_permissions_table()
        actions = (*HUMAN_BUNDLE_ACTIONS, VaultAction.USE) if resource.kind == VaultKind.BUNDLE else VaultAction
        # Vault serializes publication under its write lock, including retries.
        with self.auth.engine.begin() as conn:
            previous = conn.execute(self.bindings.update().where(self.match).values(
                last_change=self.bindings.c.last_change).returning(self.bindings.c.last_change)).scalar_one()
            if previous == change_id:
                return
            existing = set(conn.scalars(select(table.c.code).where(table.c.code.in_([prefix+a for a in actions]))))
            self.auth.add_permissions([dict(code=prefix+a, label=f'{a} {resource.kind} {resource.identifier}')
                                       for a in actions if prefix+a not in existing], connection=conn)
            for adding, kind, key, identifier, action in changes:
                if self.auth.get_principal(kind, key, connection=conn) != identifier:
                    continue  # Retirement has already removed the original grants.
                apply = self.auth.grant_permissions if adding else self.auth.revoke_permissions
                apply(kind, key, [prefix + action], connection=conn)
            conn.execute(self.bindings.update().where(self.match).values(last_change=change_id))
