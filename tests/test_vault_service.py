"""Vault behaviour with a host-provided directory and disposable SQLite files."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from uuid import uuid4

from evessa.contrib.authorisation.subjects import Subject, SubjectSet
from evessa.contrib.users.access import Actor, OperatorScope
from evessa.contrib.users.errors import AccessDenied
from pydewo.agent.lib.private_files import create_private_directory

from evvault.access import VaultAccess
from evvault.crypto import VaultCipher
from evvault.models import (CREATE_BUNDLE, CREATE_ENTRY, ExecutionCaller, Member, ResourceGrant,
                           VaultAction, VaultConflict, VaultIntegrityError, VaultKind, VaultNotFound)
from evvault.service import VaultService
from evvault.storage import VaultStore


class TestDirectory:
    def __init__(self, users, pipeline):
        self.subjects = {Subject('user', user) for user in users} | {Subject('pipeline', pipeline)}

    def require(self, subjects):
        if not self.subjects.issuperset(subjects):
            raise ValueError('Unknown grant recipient.')

    def resolveCurrent(self, user_id):
        subject = Subject('user', user_id)
        if subject not in self.subjects:
            raise AccessDenied('Unknown user.')
        return SubjectSet(frozenset((subject,)))

    def group_users(self, group_id, *, offset=0, limit=128):
        return ()


class VaultFixture(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())) / 'private'
        create_private_directory(self.root)
        self.actor = Actor(str(uuid4()))
        self.reader = Actor(str(uuid4()))
        self.pipeline = str(uuid4())
        directory = TestDirectory((self.actor.subject, self.reader.subject), self.pipeline)
        self.access = VaultAccess(directory, directory, OperatorScope(self.actor, (CREATE_ENTRY, CREATE_BUNDLE)))
        self.key = self.root / 'key'
        VaultCipher.generate_key_file(self.key)
        self.cipher = VaultCipher.from_file(self.key)
        self.store = VaultStore.initialize(self.root / 'vault.db', self.cipher, operator='fixture')
        self.service = VaultService(store=self.store, cipher=self.cipher, access=self.access)
        self.execution = ExecutionCaller(self.reader.subject, self.pipeline, 'job-1')

    def entry(self, name='password', value='original credential'):
        return self.service.create_entry(self.actor, name=name, description='', version=1, value=value).record

    def bundle(self, entry, name='deployment', version=1):
        return self.service.create_bundle(self.actor, name=name, description='', version=version,
            members=(Member('password', entry.resource.identifier, 1),)).record

    def grant(self, record, subject, *actions):
        current = self.service.get_record(self.actor, record.resource)
        grants = tuple(g for g in self.service.get_grants(self.actor, record.resource) if g.subject != subject)
        return self.service.replace_grants(self.actor, record.resource,
            grants=(*grants, *(ResourceGrant(record.resource, subject, action) for action in actions)),
            expected_revision=current.revision)

    def permit_execution(self, *records):
        for record in records:
            self.grant(record, Subject('user', self.reader.subject), VaultAction.USE)
            self.grant(record, Subject('pipeline', self.pipeline), VaultAction.USE)


class VaultServiceTests(VaultFixture):
    def test_single_member_edit_preserves_other_restricted_references(self):
        first = self.entry()
        second = self.entry('second', 'other value')
        bundle = self.service.create_bundle(self.actor, name='pair', description='', version=1,
            members=(Member('first', first.resource.identifier, 1),
                     Member('second', second.resource.identifier, 1))).record
        self.grant(bundle, Subject('user', self.reader.subject), VaultAction.EDIT)
        self.service.change_member(self.reader, bundle.resource.identifier, version=1,
                                   name='first', member=None, expected_revision=1)
        members = self.service.get_members(self.actor, bundle.resource.identifier, version=1)
        self.assertEqual([m['entry_id'] for m in members], [second.resource.identifier])
        hidden = self.service.get_members(self.reader, bundle.resource.identifier, version=1)
        self.assertIsNone(hidden[0]['entry_id'])
        self.assertIsNone(hidden[0]['entry_name'])
        with self.assertRaises(AccessDenied):
            self.service.change_member(self.reader, bundle.resource.identifier, version=1,
                name='first', member=Member('first', first.resource.identifier, 1), expected_revision=2)
        self.assertEqual(len(self.service.get_members(self.actor, bundle.resource.identifier, version=1)), 1)

    def test_shared_values_editable_members_and_bulk_versions(self):
        entry = self.entry()
        other = self.entry('independent', 'independent value')
        first = self.bundle(entry)
        self.bundle(entry, 'discovery')
        self.service.add_entry_version(self.actor, entry.resource.identifier, version=2, value='v2')
        self.service.update_values(self.actor, entry.resource.identifier, versions=(1, 2),
                                  value='replacement', expected_revisions={1: 1, 2: 1})
        for name in ('deployment', 'discovery'):
            self.assertEqual(self.service.use_bundle(self.actor, name, version=1)['password'], 'replacement')
        self.assertEqual(self.service.reveal_entry(self.actor, other.resource.identifier, version=1), 'independent value')
        self.service.replace_members(self.actor, first.resource.identifier, version=1,
            members=(Member('new_name', other.resource.identifier, 1),), expected_revision=1)
        self.assertEqual(dict(self.service.use_bundle(self.actor, 'deployment', version=1)), {'new_name': 'independent value'})
        self.permit_execution(other, first)
        with self.assertRaises(VaultNotFound):
            self.service.read_value(self.execution, 'deployment', 'password', version=1)

    def test_user_and_pipeline_permissions_are_independently_required(self):
        entry = self.entry()
        bundle = self.bundle(entry)
        for record in (entry, bundle):
            self.grant(record, Subject('user', self.reader.subject), VaultAction.USE)
        with self.assertRaises(AccessDenied):
            self.service.read_bundle(self.execution, 'deployment', version=1)
        self.grant(bundle, Subject('pipeline', self.pipeline), VaultAction.USE)
        with self.assertRaises(AccessDenied):
            self.service.read_bundle(self.execution, 'deployment', version=1)
        self.grant(entry, Subject('pipeline', self.pipeline), VaultAction.USE)
        self.assertEqual(self.service.read_value(self.execution, 'deployment', 'password', version=1), 'original credential')
        self.grant(entry, Subject('user', self.reader.subject))
        with self.assertRaises(AccessDenied):
            self.service.read_bundle(self.execution, 'deployment', version=1)

    def test_use_reveal_edit_and_creation_are_distinct(self):
        entry = self.entry()
        bundle = self.bundle(entry)
        self.permit_execution(entry, bundle)
        with self.assertRaises(AccessDenied):
            self.service.reveal_bundle(self.reader, 'deployment', version=1)
        with self.assertRaises(AccessDenied):
            self.service.create_entry(self.reader, name='denied', description='', version=1, value='unused')
        self.grant(entry, Subject('user', self.reader.subject), VaultAction.EDIT)
        self.service.update_values(self.reader, entry.resource.identifier, versions=(1,),
                                  value='edited without reveal', expected_revisions={1: 1})
        with self.assertRaises(AccessDenied):
            self.service.reveal_entry(self.reader, entry.resource.identifier, version=1)
        self.assertEqual(self.service.reveal_entry(self.actor, entry.resource.identifier, version=1), 'edited without reveal')

    def test_inconsistent_grants_save_warn_and_failed_read_is_not_partial(self):
        entry = self.entry()
        bundle = self.bundle(entry)
        result = self.grant(bundle, Subject('user', self.reader.subject), VaultAction.USE)
        self.assertTrue(result.impact.issues)
        with self.assertRaises(AccessDenied):
            self.service.use_bundle(self.reader, 'deployment', version=1)
        self.assertEqual(self.service.get_members(self.reader, bundle.resource.identifier, version=1),
                         ({'name': 'password', 'entry_id': None, 'entry_version': None, 'entry_name': None},))

    def test_revisions_and_audit_are_atomic_and_reads_do_not_append_audit(self):
        entry = self.entry(value='DO-NOT-LOG-THIS')
        self.bundle(entry)
        before = self.service.get_audit(self.actor, entry.resource)
        for _ in range(3):
            self.service.use_bundle(self.actor, 'deployment', version=1)
        self.assertEqual(before, self.service.get_audit(self.actor, entry.resource))
        self.service.update_values(self.actor, entry.resource.identifier, versions=(1,),
                                  value='NEW-PRIVATE-VALUE', expected_revisions={1: 1})
        with self.assertRaises(VaultConflict):
            self.service.update_values(self.actor, entry.resource.identifier, versions=(1,),
                                      value='LOST-EDIT', expected_revisions={1: 1})
        after = self.service.get_audit(self.actor, entry.resource)
        self.assertEqual(len(after), len(before) + 1)
        self.assertNotIn('PRIVATE-VALUE', repr(after))
        self.assertNotIn('DO-NOT-LOG', repr(after))
        self.assertNotIn('NEW-PRIVATE-VALUE', repr(self.service.use_bundle(self.actor, 'deployment', version=1)))
        for path in self.root.glob('vault.db*'):
            self.assertNotIn(b'NEW-PRIVATE-VALUE', path.read_bytes())

    def test_bulk_failure_rolls_back_values_and_audit(self):
        class FailingCipher(VaultCipher):
            def encrypt_value(self, vault_id, entry_id, version, value):
                if version == 2:
                    raise VaultIntegrityError('Injected encryption failure.')
                return super().encrypt_value(vault_id, entry_id, version, value)

        entry = self.entry()
        self.service.add_entry_version(self.actor, entry.resource.identifier, version=2, value='second')
        before = self.service.get_audit(self.actor, entry.resource)
        service = VaultService(store=self.store, cipher=FailingCipher.from_file(self.key), access=self.access)
        with self.assertRaises(VaultIntegrityError):
            service.update_values(self.actor, entry.resource.identifier, versions=(1, 2),
                                  value='never saved', expected_revisions={1: 1, 2: 1})
        self.assertEqual(self.service.reveal_entry(self.actor, entry.resource.identifier, version=1), 'original credential')
        self.assertEqual(self.service.get_audit(self.actor, entry.resource), before)

    def test_in_progress_read_keeps_snapshot_and_next_read_observes_revocation(self):
        reached, resume = Event(), Event()

        class PausingCipher(VaultCipher):
            def decrypt_value(self, *args):
                reached.set()
                if not resume.wait(10):
                    raise AssertionError('Writer did not complete.')
                return super().decrypt_value(*args)

        entry = self.entry()
        bundle = self.bundle(entry)
        self.permit_execution(entry, bundle)
        service = VaultService(store=self.store, cipher=PausingCipher.from_file(self.key), access=self.access)
        with ThreadPoolExecutor(max_workers=1) as pool:
            read = pool.submit(service.read_bundle, self.execution, 'deployment', version=1)
            try:
                self.assertTrue(reached.wait(10))
                self.service.update_values(self.actor, entry.resource.identifier, versions=(1,),
                                          value='new value', expected_revisions={1: 1})
                self.grant(entry, Subject('user', self.reader.subject))
            finally:
                resume.set()
            self.assertEqual(read.result(timeout=10)['password'], 'original credential')
        with self.assertRaises(AccessDenied):
            self.service.read_bundle(self.execution, 'deployment', version=1)

    def test_unknown_principals_invalid_members_and_limits_fail_without_changes(self):
        entry = self.entry(value='')
        bundle = self.bundle(entry)
        with self.assertRaises(ValueError):
            self.grant(entry, Subject('user', str(uuid4())), VaultAction.USE)
        with self.assertRaises(ValueError):
            self.grant(entry, Subject('pipeline', self.pipeline), VaultAction.REVEAL)
        with self.assertRaises(ValueError):
            self.service.create_entry(self.actor, name='large', description='', version=1, value='x' * 65537)
        with self.assertRaises(VaultNotFound):
            self.service.replace_members(self.actor, bundle.resource.identifier, version=1,
                members=(Member('missing', entry.resource.identifier, 2),), expected_revision=1)
        self.assertEqual(self.service.use_bundle(self.actor, 'deployment', version=1)['password'], '')
        with self.assertRaises(ValueError):
            self.service.use_bundle(self.actor, 'deployment', version=True)

    def test_metadata_lists_filter_access_and_preserve_pagination(self):
        entry = self.entry()
        self.entry('other')
        self.assertEqual(self.service.list_records(self.reader, VaultKind.ENTRY), ())
        self.grant(entry, Subject('user', self.reader.subject), VaultAction.VIEW)
        self.assertEqual([r.name for r in self.service.list_records(self.reader, VaultKind.ENTRY)], ['password'])
        self.assertEqual(len(self.service.list_records(self.actor, VaultKind.ENTRY, limit=1)), 1)
        self.assertEqual(len(self.service.list_records(self.actor, VaultKind.ENTRY, offset=1, limit=1)), 1)
        with self.assertRaises(AccessDenied):
            self.service.get_grants(self.reader, entry.resource)

    def test_aliases_decrypt_once_and_denial_decrypts_nothing(self):
        class CountingCipher(VaultCipher):
            def __init__(self, key):
                super().__init__(key)
                self.count = 0
            def decrypt_value(self, *args):
                self.count += 1
                return super().decrypt_value(*args)
        entry = self.entry()
        self.service.create_bundle(self.actor, name='aliases', description='', version=1,
            members=(Member('one', entry.resource.identifier, 1), Member('two', entry.resource.identifier, 1)))
        cipher = CountingCipher.from_file(self.key)
        service = VaultService(store=self.store, cipher=cipher, access=self.access)
        self.assertEqual(len(service.use_bundle(self.actor, 'aliases', version=1)), 2)
        self.assertEqual(cipher.count, 1)
        with self.assertRaises(AccessDenied):
            service.use_bundle(self.reader, 'aliases', version=1)
        self.assertEqual(cipher.count, 1)

    def test_all_versions_update_requires_the_reviewed_set(self):
        entry = self.entry()
        self.service.add_entry_version(self.actor, entry.resource.identifier, version=2, value='second')
        with self.assertRaises(VaultConflict):
            self.service.update_values(self.actor, entry.resource.identifier, versions='all', value='replacement',
                                       expected_revisions={1: 1})
        self.service.update_values(self.actor, entry.resource.identifier, versions='all', value='replacement',
                                   expected_revisions={1: 1, 2: 1})
        for version in (1, 2):
            self.assertEqual(self.service.reveal_entry(self.actor, entry.resource.identifier, version=version), 'replacement')

    def test_swapped_ciphertext_is_rejected(self):
        entry = self.entry()
        other = self.entry('other', 'other-secret')
        with closing(sqlite3.connect(self.store.path)) as connection:
            connection.execute('''UPDATE vault_entry_versions SET ciphertext=(SELECT ciphertext
                FROM vault_entry_versions WHERE entry_id=?) WHERE entry_id=?''',
                (other.resource.identifier, entry.resource.identifier))
            connection.commit()
        with self.assertRaises(VaultIntegrityError):
            self.service.reveal_entry(self.actor, entry.resource.identifier, version=1)

    def test_wrong_service_cipher_is_rejected_before_any_write(self):
        key = self.root / 'wrong-key'
        VaultCipher.generate_key_file(key)
        with self.assertRaises(VaultIntegrityError):
            VaultService(store=self.store, cipher=VaultCipher.from_file(key), access=self.access)

    def test_concurrent_bulk_update_cannot_mix_old_and_new_values(self):
        reached, resume = Event(), Event()
        class PausingCipher(VaultCipher):
            def decrypt_value(self, *args):
                reached.set()
                if not resume.wait(10):
                    raise AssertionError('Writer did not finish.')
                return super().decrypt_value(*args)
        entry = self.entry(value='old')
        self.service.add_entry_version(self.actor, entry.resource.identifier, version=2, value='old')
        self.service.create_bundle(self.actor, name='two-versions', description='', version=1,
            members=(Member('one', entry.resource.identifier, 1), Member('two', entry.resource.identifier, 2)))
        reader = VaultService(store=self.store, cipher=PausingCipher.from_file(self.key), access=self.access)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(reader.use_bundle, self.actor, 'two-versions', version=1)
            try:
                self.assertTrue(reached.wait(10))
                self.service.update_values(self.actor, entry.resource.identifier, versions='all', value='new',
                                           expected_revisions={1: 1, 2: 1})
            finally:
                resume.set()
            self.assertEqual(dict(pending.result(timeout=10)), {'one': 'old', 'two': 'old'})
        self.assertEqual(dict(self.service.use_bundle(self.actor, 'two-versions', version=1)), {'one': 'new', 'two': 'new'})
