"""Vault resource permissions and host-supplied principal lookup."""
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from evessa.contrib.authorisation.subjects import Subject, SubjectSet
from evessa.contrib.users.errors import AccessDenied

from .models import (CREATE_BUNDLE, CREATE_ENTRY, HUMAN_BUNDLE_ACTIONS, ExecutionCaller, Resource, ResourceGrant,
                     VaultAction, VaultKind, VaultRecord, bundle_permission, validate_id)


class PrincipalDirectory(Protocol):
    def require(self, subjects: Iterable[Subject]) -> None:
        """Require each grant recipient to exist in the host directory."""
        ...

    def group_users(self, group_id: str, *, offset: int = 0, limit: int = 128) -> Sequence[str]:
        """Return a page of active user IDs for grant-impact reporting."""
        ...


class VaultAccess:
    def __init__(self, subjects, principals: PrincipalDirectory, application_policy):
        self.subjects = subjects
        self.principals = principals
        self.application_policy = application_policy

    def resolve(self, actor):
        return self.subjects.resolveCurrent(validate_id(actor.subject))

    def execution_subjects(self, execution: ExecutionCaller):
        if not isinstance(execution, ExecutionCaller):
            raise TypeError('Runtime reads require a trusted ExecutionCaller.')
        self.subjects.resolveCurrent(execution.user_id)  # Reject inactive runners.
        pipeline = SubjectSet(frozenset((Subject('pipeline', execution.pipeline_id),)))
        self.principals.require(pipeline.subjects)
        return pipeline

    def require_create(self, actor, kind):
        self.application_policy.require(actor, CREATE_ENTRY if kind == VaultKind.ENTRY else CREATE_BUNDLE)

    @staticmethod
    def allowed(subjects, resource, grants):
        if not isinstance(subjects, SubjectSet) or not isinstance(resource, Resource):
            raise TypeError('Supply one caller’s subjects and one vault resource.')
        actions = set()
        for grant in grants:
            if not isinstance(grant, ResourceGrant):
                raise TypeError('Supply vault grant records.')
            if grant.resource == resource and grant.subject in subjects.subjects:
                actions.add(grant.action)
                if (resource.kind == VaultKind.BUNDLE and grant.subject.kind != 'pipeline'
                        and grant.action == VaultAction.VIEW):
                    actions.update((VaultAction.USE, VaultAction.REVEAL))
        return frozenset(actions)

    def require_visible(self, subjects, resource, grants):
        actions = self.allowed(subjects, resource, grants)
        if not actions or (resource.kind == VaultKind.BUNDLE and VaultAction.VIEW not in actions):
            raise AccessDenied('This vault object is not available.')

    def require(self, subjects, resource, action, grants):
        if VaultAction(action) not in self.allowed(subjects, resource, grants):
            raise AccessDenied('This vault operation is not permitted.')

    def validate_grants(self, resource, grants):
        VaultKind(resource.kind)
        validate_id(resource.identifier)
        grants = tuple(grants)
        for grant in grants:
            if not isinstance(grant, ResourceGrant) or grant.resource != resource:
                raise ValueError('Every grant must belong to the selected vault object.')
            VaultAction(grant.action)
            if grant.subject.kind != 'group':
                validate_id(grant.subject.identifier)
            if grant.subject.kind not in ('user', 'group', 'pipeline'):
                raise ValueError('Vault grants require a user, group or pipeline.')
            if grant.subject.kind == 'pipeline' and grant.action != VaultAction.USE:
                raise ValueError('Pipelines may receive only vault use grants.')
        if len(set(grants)) != len(grants):
            raise ValueError('Duplicate vault grant.')
        self.principals.require({g.subject for g in grants})
        if resource.kind == VaultKind.BUNDLE:
            return tuple(dict.fromkeys(ResourceGrant(resource, g.subject, bundle_permission(g.action, g.subject.kind))
                                       for g in grants))
        return grants

    @staticmethod
    def creator_grants(actor, resource):
        actions = HUMAN_BUNDLE_ACTIONS if resource.kind == VaultKind.BUNDLE else VaultAction
        return tuple(ResourceGrant(resource, Subject('user', actor.subject), action) for action in actions)


@dataclass(frozen=True)
class GrantIssue:
    bundle_id: str | None
    version: int | None
    member_name: str | None
    subject: Subject | None
    action: str | None
    reason: str
    affected_user: str | None = None


@dataclass(frozen=True)
class GrantImpact:
    issues: tuple[GrantIssue, ...] = ()
    has_more: bool = False


@dataclass(frozen=True)
class MutationResult:
    record: VaultRecord
    impact: GrantImpact = GrantImpact()
