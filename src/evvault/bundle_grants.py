"""Translate Vault bundle actions to permissions owned by the configured evauth store."""
from uuid import UUID

from evauth import Permission
from evauth.resource_grants import Grant
from evessa.contrib.authorisation.subjects import Subject

from .models import (BUNDLE_PERMISSIONS_PREFIX, HUMAN_BUNDLE_ACTIONS, Resource, ResourceGrant,
                     VaultAction, VaultKind, bundle_permission, validate_id)


class BundleGrants:
    def __init__(self, auth, vault_id, *, user_key=str):
        self.editor = auth.resourceGrants(vault_id)
        self.user_key = user_key

    def getPermissionsByPrefix(self, actor, prefix):
        return self.editor.getPermissionsByPrefix(self.user_key(actor.subject), prefix)

    def for_caller(self, identifier, subjects):
        """Check the current human's effective grants or this pipeline's independent grant."""
        resource = Resource(VaultKind.BUNDLE, identifier)
        owner = BUNDLE_PERMISSIONS_PREFIX + identifier
        result = []
        for subject in subjects.subjects:
            if subject.kind == 'user':
                codes = self.editor.getPermissionsByPrefix(self.user_key(subject.identifier), owner + '.')
                actions = HUMAN_BUNDLE_ACTIONS
            elif subject.kind == 'pipeline':
                codes = self.editor.principal_codes(owner, 'pipeline', subject.identifier)
                actions = (VaultAction.USE,)
            else:
                continue  # evauth includes inherited group and role grants in the user's effective codes.
            result.extend(ResourceGrant(resource, subject, action) for action in actions if f'{owner}.{action}' in codes)
        return tuple(result)

    def grants(self, identifiers, *, inherited):
        resources = [BUNDLE_PERMISSIONS_PREFIX + identifier for identifier in identifiers]
        result = []
        for grant in self.editor.grants(resources, inherited=inherited):
            owner, action = grant.code.rsplit('.', 1)
            resource = Resource(VaultKind.BUNDLE, owner.removeprefix(BUNDLE_PERMISSIONS_PREFIX))
            subject = Subject(grant.kind, str(UUID(grant.principal)))
            result.append(ResourceGrant(resource, subject, VaultAction(action)))
        return tuple(result)

    def _assignments(self, resource, rows):
        for kind, principal, action in rows:
            action = bundle_permission(action, kind)
            if kind == 'pipeline' and action != VaultAction.USE:
                raise ValueError('Pipelines may receive only bundle use.')
            principal = self.user_key(principal) if kind == 'user' else str(UUID(principal))
            yield Grant(kind, principal, f'{resource}.{action}')

    def publish(self, identifier, changes, revision, change_id):
        resource = BUNDLE_PERMISSIONS_PREFIX + validate_id(identifier)
        permissions = []
        for action in HUMAN_BUNDLE_ACTIONS:
            label = action.value.replace('_', ' ').capitalize()
            permissions.append(Permission(f'{resource}.{action}', f'{label} bundle', f'{label} Vault bundle {identifier}.'))
        self.editor.apply(resource, permissions, add=self._assignments(resource, changes['add']),
                          remove=self._assignments(resource, changes['remove']), revision=revision, change_id=change_id)
