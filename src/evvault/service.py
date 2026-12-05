"""Credential use cases: authorise, transact and audit at one boundary."""
from dataclasses import asdict
from itertools import islice

from evauth import UserAuthManager
from evessa.contrib.authorisation.subjects import SubjectSet
from evessa.contrib.users.errors import AccessDenied

from .access import GrantImpact, GrantIssue, MutationResult
from .models import (BUNDLE_PERMISSIONS_PREFIX, Resource, ResourceGrant, HUMAN_BUNDLE_ACTIONS, MAX_MEMBERS,
                     Member, SecretValues, VaultAction, VaultConfigurationError, VaultConflict, VaultKind,
                     VaultNotFound, visible_bundle_ids, validate_description, validate_id, validate_name, validate_page,
                     validate_value, validate_version)


def group_grants(grants):
    grouped = {}
    for grant in grants:
        grouped.setdefault(grant.resource, []).append(grant)
    return grouped


class VaultService:
    def __init__(self, *, store, cipher, access):
        # Validate the pair once: a separately supplied wrong cipher must not write unreadable entries.
        store.check_key(cipher)
        if store.bundle_grants is None:
            raise VaultConfigurationError('Migrate and bind the Vault to its configured evauth database before serving requests.')
        self.store = store
        self.cipher = cipher
        self.access = access

    @staticmethod
    def _resource(kind, identifier):
        return Resource(VaultKind(kind), validate_id(identifier))

    def _require(self, transaction, subjects, resource, action=None):
        record = transaction.get_record(resource)
        grants = transaction.grants((resource,), caller=subjects)
        if action is None:
            self.access.require_visible(subjects, resource, grants)
        else:
            self.access.require(subjects, resource, action, grants)
        return record

    def list_records(self, actor, kind, *, offset=0, limit=50):
        validate_page(offset, limit)
        if VaultKind(kind) == VaultKind.BUNDLE:
            return self._visible_bundles(actor, offset, limit)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            return transaction.list_records(VaultKind(kind), subjects, offset, limit)

    def getUserVisibleBundles(self, actor=None):
        """Return every bundle summary visible to this caller in bundle-name order."""
        return self._visible_bundles(actor, 0, -1)

    def hasUserVisibleBundle(self):
        return bool(self._visible_bundles(None, 0, 1))

    def _visible_bundles(self, actor, offset, limit):
        if actor is not None:
            self.access.resolve(actor)
        with self.store.transaction() as transaction:
            if actor is None:
                codes = UserAuthManager.current().getPermissionsByPrefix(BUNDLE_PERMISSIONS_PREFIX)
            else:
                codes = self.store.bundle_grants.getPermissionsByPrefix(actor, BUNDLE_PERMISSIONS_PREFIX)
            return transaction.bundle_summaries(visible_bundle_ids(codes), offset, limit)

    def get_record(self, actor, resource):
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            return self._require(transaction, subjects, resource)

    def inspect(self, actor, resource):
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            record = transaction.get_record(resource)
            grants = transaction.grants((resource,), caller=subjects)
            self.access.require_visible(subjects, resource, grants)
            return record, self.access.allowed(subjects, resource, grants)

    def get_version(self, actor, resource, version):
        validate_version(version)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource)
            return transaction.version(resource, version)

    def all_version_revisions(self, actor, resource):
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource, VaultAction.EDIT)
            return transaction.version_revisions(resource)

    def get_bundle_version(self, actor, name, *, version):
        """Resolve a named bundle/version for consumers without reading values."""
        validate_name(name)
        validate_version(version)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            record = transaction.find_record(VaultKind.BUNDLE, name)
            self._require(transaction, subjects, record.resource)
            transaction.version(record.resource, version)
            return record

    def list_versions(self, actor, resource, *, offset=0, limit=50):
        validate_page(offset, limit)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource)
            return transaction.versions(resource, offset, limit)

    def get_grants(self, actor, resource):
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource, VaultAction.MANAGE_PERMISSIONS)
            return transaction.grants((resource,), inherited=False)

    def get_audit(self, actor, resource, *, offset=0, limit=50):
        validate_page(offset, limit)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource, VaultAction.MANAGE_PERMISSIONS)
            return transaction.audit_records(resource, offset, limit)

    def create_entry(self, actor, *, name, description, version, value):
        validate_name(name)
        validate_description(description)
        validate_version(version)
        validate_value(value)
        self.access.resolve(actor)
        self.access.require_create(actor, VaultKind.ENTRY)
        with self.store.transaction(write=True) as transaction:
            record = transaction.create_record(VaultKind.ENTRY, name, description)
            encrypted = self.cipher.encrypt_value(self.store.vault_id, record.resource.identifier, version, value)
            transaction.add_version(record.resource, version, encrypted)
            transaction.replace_grants(record.resource, self.access.creator_grants(actor, record.resource))
            transaction.audit(actor.subject, 'create_entry', record.resource, version,
                              {'creator_actions': [str(a) for a in VaultAction]})
            return MutationResult(record)

    def _validate_members(self, transaction, subjects, members, previous=()):
        members = tuple(members)
        if len(members) > MAX_MEMBERS or any(not isinstance(m, Member) for m in members):
            raise ValueError('A bundle requires at most 128 Member records.')
        if len({m.name for m in members}) != len(members):
            raise ValueError('Bundle member names must be unique.')
        pairs = {(m.entry_id, m.entry_version) for m in members}
        if transaction.existing_entry_versions(pairs) != pairs:
            raise VaultNotFound('A referenced entry version does not exist.')
        new = pairs - {(m.entry_id, m.entry_version) for m in previous}
        resources = {self._resource(VaultKind.ENTRY, pair[0]) for pair in new}
        grants = transaction.grants(resources)
        for resource in resources:
            self.access.require_visible(subjects, resource, grants)
        return members

    def create_bundle(self, actor, *, name, description, version, members):
        validate_name(name)
        validate_description(description)
        validate_version(version)
        subjects = self.access.resolve(actor)
        self.access.require_create(actor, VaultKind.BUNDLE)
        with self.store.transaction(write=True) as transaction:
            members = self._validate_members(transaction, subjects, members)
            record = transaction.create_record(VaultKind.BUNDLE, name, description)
            transaction.add_version(record.resource, version)
            transaction.insert_members(record.resource, version, members)
            transaction.replace_grants(record.resource, self.access.creator_grants(actor, record.resource))
            transaction.audit(actor.subject, 'create_bundle', record.resource, version,
                {'members': [asdict(m) for m in members], 'creator_actions': [str(a) for a in HUMAN_BUNDLE_ACTIONS]})
            return MutationResult(record, self._impact(transaction, subjects, ((record.resource.identifier, version),)))

    def add_entry_version(self, actor, entry_id, *, version, value):
        resource = self._resource(VaultKind.ENTRY, entry_id)
        validate_version(version)
        validate_value(value)
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            record = self._require(transaction, subjects, resource, VaultAction.EDIT)
            encrypted = self.cipher.encrypt_value(self.store.vault_id, entry_id, version, value)
            transaction.add_version(resource, version, encrypted)
            transaction.audit(actor.subject, 'add_entry_version', resource, version, {})
            return MutationResult(record)

    def add_bundle_version(self, actor, bundle_id, *, version, members):
        resource = self._resource(VaultKind.BUNDLE, bundle_id)
        validate_version(version)
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            record = self._require(transaction, subjects, resource, VaultAction.EDIT)
            members = self._validate_members(transaction, subjects, members)
            transaction.add_version(resource, version)
            transaction.insert_members(resource, version, members)
            transaction.audit(actor.subject, 'add_bundle_version', resource, version,
                              {'members': [asdict(m) for m in members]})
            return MutationResult(record, self._impact(transaction, subjects, ((bundle_id, version),)))

    def update_description(self, actor, resource, *, description, expected_revision):
        validate_description(description)
        validate_version(expected_revision)
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            self._require(transaction, subjects, resource, VaultAction.EDIT)
            record = transaction.edit_record(resource, description, expected_revision)
            transaction.audit(actor.subject, 'update_description', resource, None,
                              {'before_revision': expected_revision, 'after_revision': record.revision})
            return MutationResult(record)

    def update_values(self, actor, entry_id, *, versions, value, expected_revisions):
        resource = self._resource(VaultKind.ENTRY, entry_id)
        validate_value(value)
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            record = self._require(transaction, subjects, resource, VaultAction.EDIT)
            current = transaction.version_revisions(resource)
            selected = tuple(current) if versions == 'all' else tuple(versions)
            if versions == 'all' and set(expected_revisions) != set(current):
                raise VaultConflict('The set of entry versions changed; reload before updating all versions.')
            if not selected or len(set(selected)) != len(selected) or set(expected_revisions) != set(selected):
                raise ValueError('Select distinct versions and supply every observed revision.')
            for version in selected:
                validate_version(version)
                validate_version(expected_revisions[version])
                if current.get(version) != expected_revisions[version]:
                    raise VaultConflict('An entry version changed; reload before saving.')
            for version in selected:
                encrypted = self.cipher.encrypt_value(self.store.vault_id, entry_id, version, value)
                transaction.replace_value(resource, version, encrypted, expected_revisions[version])
            transaction.audit(actor.subject, 'update_values', resource, None,
                              {'before_revisions': expected_revisions,
                               'after_revisions': {v: expected_revisions[v] + 1 for v in selected}})
            return MutationResult(record)

    def replace_members(self, actor, bundle_id, *, version, members, expected_revision):
        resource = self._resource(VaultKind.BUNDLE, bundle_id)
        validate_version(version)
        validate_version(expected_revision)
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            record = self._require(transaction, subjects, resource, VaultAction.EDIT)
            previous = transaction.members(bundle_id, version)
            return self._save_members(transaction, actor, subjects, record, version, previous,
                                      members, expected_revision)

    def change_member(self, actor, bundle_id, *, version, name, member, expected_revision):
        """Edit one alias without exposing the other entries' restricted references."""
        resource = self._resource(VaultKind.BUNDLE, bundle_id)
        validate_name(name)
        validate_version(version)
        validate_version(expected_revision)
        if member is not None and (not isinstance(member, Member) or member.name != name):
            raise ValueError('The replacement must use the selected member name.')
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            record = self._require(transaction, subjects, resource, VaultAction.EDIT)
            previous = transaction.members(bundle_id, version)
            members = tuple(m for m in previous if m.name != name)
            if member is None and len(members) == len(previous):
                raise VaultNotFound('The bundle member does not exist.')
            if member is not None:
                members += (member,)
            return self._save_members(transaction, actor, subjects, record, version, previous,
                                      members, expected_revision)

    def _save_members(self, transaction, actor, subjects, record, version, previous, members, revision):
        members = self._validate_members(transaction, subjects, members, previous)
        transaction.replace_members(record.resource, version, members, revision)
        transaction.audit(actor.subject, 'replace_members', record.resource, version,
            {'before': [asdict(m) for m in previous], 'after': [asdict(m) for m in members],
             'before_revision': revision, 'after_revision': revision + 1})
        return MutationResult(record, self._impact(transaction, subjects,
                              ((record.resource.identifier, version),)))

    @staticmethod
    def _grant_details(grants):
        return [{'subject_kind': g.subject.kind, 'subject_id': g.subject.identifier, 'action': str(g.action)}
                for g in grants]

    def replace_grants(self, actor, resource, *, grants, expected_revision, expected_grants=None):
        validate_version(expected_revision)
        subjects = self.access.resolve(actor)
        with self.store.transaction(write=True) as transaction:
            record = self._require(transaction, subjects, resource, VaultAction.MANAGE_PERMISSIONS)
            grants = self.access.validate_grants(resource, grants)
            previous = transaction.grants((resource,), inherited=False)
            if expected_grants is not None and set(expected_grants) != set(previous):
                raise VaultConflict('Permissions changed. Reload before saving.')
            record = transaction.edit_record(resource, record.description, expected_revision)
            transaction.replace_grants(resource, grants, previous=previous)
            transaction.audit(actor.subject, 'replace_grants', resource, None,
                {'before': self._grant_details(previous), 'after': self._grant_details(grants),
                 'before_revision': expected_revision, 'after_revision': record.revision})
            return MutationResult(record, self._impact(transaction, subjects, self._bundles(transaction, resource)))

    def _read_bundle(self, callers, name, version, action, member=None):
        validate_name(name)
        validate_version(version)
        if member is not None:
            validate_name(member)
        with self.store.transaction() as transaction:
            record = transaction.find_record(VaultKind.BUNDLE, name)
            resource = record.resource
            for subjects in callers:
                self.access.require(subjects, resource, action, transaction.grants((resource,), caller=subjects))
            transaction.version(resource, version)
            stored = transaction.values(resource.identifier, version, member)
            if member is not None and not stored:
                raise VaultNotFound('The bundle member does not exist.')
            entries = {self._resource(VaultKind.ENTRY, v.member.entry_id) for v in stored}
            grants = group_grants(transaction.grants(entries))
            for subjects in callers:
                for target in entries:
                    self.access.require(subjects, target, action, grants.get(target, ()))
            # All checks pass before decryption; aliases share one decryption per entry/version.
            values = {}
            result = {}
            for stored_value in stored:
                key = (stored_value.member.entry_id, stored_value.member.entry_version)
                if key not in values:
                    values[key] = self.cipher.decrypt_value(self.store.vault_id, *key, stored_value.ciphertext)
                result[stored_value.member.name] = values[key]
            return SecretValues(result)

    def read_bundle(self, execution, name, *, version):
        return self._read_bundle(self.access.execution_subjects(execution), name, version, VaultAction.USE)

    def read_value(self, execution, name, member, *, version):
        return self._read_bundle(self.access.execution_subjects(execution), name, version, VaultAction.USE, member)[member]

    def use_bundle(self, actor, name, *, version):
        return self._read_bundle((self.access.resolve(actor),), name, version, VaultAction.USE)

    def reveal_bundle(self, actor, name, *, version):
        return self._read_bundle((self.access.resolve(actor),), name, version, VaultAction.REVEAL)

    def reveal_entry(self, actor, entry_id, *, version):
        resource = self._resource(VaultKind.ENTRY, entry_id)
        validate_version(version)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource, VaultAction.REVEAL)
            encrypted = transaction.entry_value(entry_id, version)
            return self.cipher.decrypt_value(self.store.vault_id, entry_id, version, encrypted)

    def get_members(self, actor, bundle_id, *, version):
        resource = self._resource(VaultKind.BUNDLE, bundle_id)
        validate_version(version)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource)
            transaction.version(resource, version)
            members = transaction.members(bundle_id, version)
            grants = transaction.grants({self._resource(VaultKind.ENTRY, m.entry_id) for m in members})
            visible = {m.entry_id for m in members
                       if self.access.allowed(subjects, self._resource(VaultKind.ENTRY, m.entry_id), grants)}
            names = transaction.entry_names(visible)
            return tuple({'name': m.name, 'entry_id': m.entry_id, 'entry_version': m.entry_version,
                          'entry_name': names[m.entry_id]}
                         if m.entry_id in visible else
                         {'name': m.name, 'entry_id': None, 'entry_version': None, 'entry_name': None}
                         for m in members)

    def _bundles(self, transaction, resource):
        offset = 0
        while True:
            if resource.kind == VaultKind.ENTRY:
                page = transaction.dependent_bundles(resource.identifier, offset, 128)
            else:
                page = tuple((resource.identifier, r.version) for r in transaction.versions(resource, offset, 128))
            yield from page
            if len(page) < 128:
                return
            offset += 128

    def grant_impact(self, actor, resource, *, offset=0, limit=50):
        validate_page(offset, limit)
        subjects = self.access.resolve(actor)
        with self.store.transaction() as transaction:
            self._require(transaction, subjects, resource)
            return self._impact(transaction, subjects, self._bundles(transaction, resource), offset, limit)

    def _impact(self, transaction, viewer, bundles, offset=0, limit=50):
        resolved = {s.identifier: viewer for s in viewer.subjects if s.kind == 'user'}

        def user_subjects(identifier):
            if identifier not in resolved:
                try:
                    resolved[identifier] = self.access.subjects.resolveCurrent(identifier)
                except AccessDenied:
                    resolved[identifier] = SubjectSet(frozenset())
            return resolved[identifier]

        def issues():
            for bundle_id, version in bundles:
                bundle = self._resource(VaultKind.BUNDLE, bundle_id)
                members = transaction.members(bundle_id, version)
                grants = group_grants(transaction.grants({bundle, *(self._resource(VaultKind.ENTRY, m.entry_id) for m in members)}))
                bundle_grants = grants.get(bundle, ())
                visible = VaultAction.VIEW in self.access.allowed(viewer, bundle, transaction.grants((bundle,), caller=viewer))
                for grant in self._value_grants(bundle_grants):
                    for member in members:
                        entry = self._resource(VaultKind.ENTRY, member.entry_id)
                        principal = grant.subject
                        subjects = user_subjects(principal.identifier) if principal.kind == 'user' else SubjectSet(frozenset((principal,)))
                        if grant.action in self.access.allowed(subjects, entry, grants.get(entry, ())):
                            continue
                        if not visible:
                            yield GrantIssue(None, None, None, None, None, 'restricted_bundle')
                            continue
                        reason = 'group_not_directly_covered' if principal.kind == 'group' else 'entry_access_missing'
                        yield GrantIssue(bundle_id, version, member.name, principal, grant.action, reason)
                        if principal.kind == 'group':
                            group_offset = 0
                            while True:
                                users = self.access.principals.group_users(principal.identifier, offset=group_offset)
                                for identifier in users:
                                    if grant.action not in self.access.allowed(user_subjects(identifier), entry, grants.get(entry, ())):
                                        yield GrantIssue(bundle_id, version, member.name, principal, grant.action,
                                                         'group_member_access_missing', identifier)
                                if len(users) < 128:
                                    break
                                group_offset += 128

        page = tuple(islice(issues(), offset, offset + limit + 1))
        return GrantImpact(page[:limit], len(page) > limit)

    @staticmethod
    def _value_grants(grants):
        for grant in grants:
            if grant.subject.kind != 'pipeline' and grant.action == VaultAction.VIEW:
                for action in (VaultAction.USE, VaultAction.REVEAL):
                    yield ResourceGrant(grant.resource, grant.subject, action)
            elif grant.action in (VaultAction.USE, VaultAction.REVEAL):
                yield grant
