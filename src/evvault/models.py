"""Vault names, limits, actions and data exchanged at service boundaries."""
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
import re
from uuid import UUID

from evessa.contrib.authorisation.subjects import Subject


MAX_VALUE_BYTES = 64 * 1024
MAX_MEMBERS = 128
MAX_PAGE_SIZE = 128
CREATE_ENTRY = 'vault.entries.create'
CREATE_BUNDLE = 'vault.bundles.create'


class VaultError(Exception):
    """An expected vault failure whose message contains no secret material."""


class VaultConfigurationError(VaultError):
    pass


class VaultConflict(VaultError):
    pass


class VaultNotFound(VaultError):
    pass


class VaultIntegrityError(VaultError):
    pass


class VaultStorageError(VaultError):
    pass


class VaultKind(StrEnum):
    ENTRY = 'vault.entry'
    BUNDLE = 'vault.bundle'


class VaultAction(StrEnum):
    VIEW = 'view'
    USE = 'use'
    REVEAL = 'reveal'
    EDIT = 'edit'
    MANAGE_PERMISSIONS = 'manage_permissions'


BUNDLE_PERMISSIONS_PREFIX = 'vault.bundle.'
HUMAN_BUNDLE_ACTIONS = (VaultAction.VIEW, VaultAction.EDIT, VaultAction.MANAGE_PERMISSIONS)


def bundle_permission(action, subject_kind):
    """Humans share one value-reading grant. Pipelines retain their execution-only grant."""
    action = VaultAction(action)
    if subject_kind != 'pipeline' and action in (VaultAction.USE, VaultAction.REVEAL):
        return VaultAction.VIEW
    return action


def validate_name(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', value) is None:
        raise ValueError('Names require 1–64 lowercase identifier characters.')
    return value


def validate_id(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError('An identifier must be a canonical UUID.')
    try:
        valid = str(UUID(value)) == value
    except ValueError:
        valid = False
    if not valid:
        raise ValueError('An identifier must be a canonical UUID.')
    return value


def visible_bundle_ids(permission_codes):
    identifiers = set()
    for code in permission_codes:
        prefix, separator, action = code.rpartition('.')
        if action != VaultAction.VIEW or not separator or not prefix.startswith(BUNDLE_PERMISSIONS_PREFIX):
            continue
        identifier = prefix[len(BUNDLE_PERMISSIONS_PREFIX):]
        try:
            identifiers.add(validate_id(identifier))
        except ValueError:
            continue
    return identifiers


def validate_version(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ValueError('Versions and revisions must be positive 64-bit integers.')
    return value


def validate_value(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError('A credential value must be text.')
    try:
        length = len(value.encode('utf-8'))
    except UnicodeError:
        raise ValueError('A credential value must be valid UTF-8 text.') from None
    if length > MAX_VALUE_BYTES:
        raise ValueError('A credential value exceeds 64 KiB.')
    return value


def validate_description(value: str) -> str:
    if not isinstance(value, str) or len(value) > 4096 or '\x00' in value:
        raise ValueError('Descriptions require text of at most 4096 characters.')
    return value


def validate_operator(value: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError('Supply a visible operator label of at most 256 characters.')
    return value


def validate_page(offset: int, limit: int) -> None:
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= MAX_PAGE_SIZE:
        raise ValueError('Use a nonnegative offset and a page size of 1–128.')


@dataclass(frozen=True)
class Resource:
    """An entry, bundle or the vault itself in a store audit event."""
    kind: str
    identifier: str

    def __post_init__(self):
        if self.kind != 'vault':
            VaultKind(self.kind)
        validate_id(self.identifier)


@dataclass(frozen=True)
class ResourceGrant:
    resource: Resource
    subject: Subject
    action: VaultAction

    def __post_init__(self):
        if not isinstance(self.resource, Resource) or not isinstance(self.subject, Subject):
            raise TypeError('Supply a vault resource and a subject.')
        VaultKind(self.resource.kind)
        VaultAction(self.action)


@dataclass(frozen=True)
class VaultRecord:
    resource: Resource
    name: str
    description: str
    revision: int


@dataclass(frozen=True)
class VersionRecord:
    version: int
    revision: int


@dataclass(frozen=True)
class Member:
    name: str
    entry_id: str
    entry_version: int

    def __post_init__(self):
        validate_name(self.name)
        validate_id(self.entry_id)
        validate_version(self.entry_version)


@dataclass(frozen=True)
class ExecutionCaller:
    """Trusted execution metadata, never authentication by itself."""
    user_id: str
    pipeline_id: str
    job_id: str

    def __post_init__(self):
        validate_id(self.user_id)
        validate_id(self.pipeline_id)
        if not isinstance(self.job_id, str) or not self.job_id.strip() or len(self.job_id) > 256:
            raise ValueError('A recorded job identifier is required.')


class SecretValues(Mapping[str, str]):
    """Values are explicitly accessible but omitted from ordinary repr/logging."""
    def __init__(self, values: Mapping[str, str]):
        self._values = dict(values)

    def __getitem__(self, name: str) -> str:
        return self._values[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f'SecretValues(members={len(self)})'
