"""Storage, key protection and recovery tests, including native Windows ACLs."""
from contextlib import closing
from pathlib import Path
import os
import sqlite3
import evauth
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from pydewo.agent.lib.private_files import create_private_directory
from evvault.config import VaultConfig
from evvault.crypto import VaultCipher
from evvault.models import VaultConfigurationError, VaultIntegrityError
from evvault.storage import VaultStore
from test_vault_service import VaultFixture


class VaultStorageTests(VaultFixture):
    def test_store_rejects_another_evauth_layout_even_if_it_registered_the_same_vault_id(self):
        settings = self.root / 'other.ini'
        settings.write_text(self.auth_settings.read_text().replace('= principal', '= other_principal'))
        evauth.initial_setup(settings)
        with evauth.AuthManager(settings=settings) as other:
            from evvault.grants import VaultGrants
            VaultGrants(other, self.store.vault_id, user_key=str).initialize()
            with self.assertRaises(VaultConfigurationError):
                VaultStore.open(self.store.path, self.cipher).bind_auth(other, initialize=True)

    def test_missing_wrong_key_schema_and_existing_destination_fail(self):
        with self.assertRaises(FileExistsError):
            VaultStore.initialize(self.store.path, self.cipher, operator='again')
        with self.assertRaises(FileNotFoundError):
            VaultStore.open(self.root / 'missing', self.cipher)
        self.assertFalse((self.root / 'missing').exists())
        with self.assertRaises(VaultConfigurationError):
            VaultCipher.from_file(self.root / 'missing-key')
        new_key = self.root / 'new-key'
        VaultCipher.generate_key_file(new_key)
        with self.assertRaises(VaultIntegrityError):
            VaultStore.open(self.store.path, VaultCipher.from_file(new_key))
        with closing(sqlite3.connect(self.store.path)) as connection:
            connection.execute('PRAGMA user_version=999')
        with self.assertRaises(VaultIntegrityError):
            VaultStore.open(self.store.path, self.cipher)

    def test_backup_rotation_and_old_backup_key_pair(self):
        entry = self.entry(value='secret-before-rotation')
        self.bundle(entry)
        backup = self.root / 'backup.sqlite3'
        self.assertEqual(self.store.backup(backup, self.cipher), 1)
        self.assertNotIn(b'secret-before-rotation', backup.read_bytes())
        new_key = self.root / 'new-key'
        VaultCipher.generate_key_file(new_key)
        new_cipher = VaultCipher.from_file(new_key)
        self.store.rotate_key(self.cipher, new_cipher, operator='rotation-test')
        self.assertEqual(VaultStore.open(self.store.path, new_cipher).verify(new_cipher), 1)
        with self.assertRaises(VaultIntegrityError):
            VaultStore.open(self.store.path, self.cipher)
        self.assertEqual(VaultStore.open(backup, self.cipher).verify(self.cipher), 1)
        with self.assertRaises(VaultIntegrityError):
            VaultStore.open(backup, new_cipher)
        with self.assertRaises(FileExistsError):
            self.store.backup(backup, new_cipher)

    def test_failed_rotation_rolls_back_every_row_and_key_check(self):
        self.entry('first')
        second = self.entry('second')
        with closing(sqlite3.connect(self.store.path)) as connection:
            connection.execute('UPDATE vault_entry_versions SET ciphertext=? WHERE entry_id=?',
                               (b'corrupt', second.resource.identifier))
            connection.commit()
            before = connection.execute('SELECT * FROM vault_entry_versions ORDER BY entry_id').fetchall()
        new_key = self.root / 'new-key'
        VaultCipher.generate_key_file(new_key)
        with self.assertRaises(VaultIntegrityError):
            self.store.rotate_key(self.cipher, VaultCipher.from_file(new_key), operator='failed-rotation')
        VaultStore.open(self.store.path, self.cipher)
        with closing(sqlite3.connect(self.store.path)) as connection:
            self.assertEqual(before, connection.execute('SELECT * FROM vault_entry_versions ORDER BY entry_id').fetchall())

    @skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_permissive_key_and_symlink_are_rejected(self):
        self.key.chmod(0o644)
        with self.assertRaises(VaultConfigurationError):
            VaultCipher.from_file(self.key)
        self.key.chmod(0o600)
        link = self.root / 'link'
        link.symlink_to(self.key)
        with self.assertRaises(VaultConfigurationError):
            VaultCipher.from_file(link)

    @skipUnless(os.name == 'nt', 'native Windows permissions')
    def test_permissive_windows_key_acl_is_rejected(self):
        import win32security
        import ntsecuritycon
        descriptor = win32security.GetFileSecurity(str(self.key), win32security.DACL_SECURITY_INFORMATION)
        acl = descriptor.GetSecurityDescriptorDacl()
        everyone = win32security.CreateWellKnownSid(win32security.WinWorldSid)
        acl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_GENERIC_READ, everyone)
        descriptor.SetSecurityDescriptorDacl(True, acl, False)
        win32security.SetFileSecurity(str(self.key), win32security.DACL_SECURITY_INFORMATION, descriptor)
        with self.assertRaises(VaultConfigurationError):
            VaultCipher.from_file(self.key)


class VaultConfigTests(TestCase):
    def test_config_requires_exact_settings_and_distinct_paths(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            settings = root / 'vault.ini'
            for body in ('', '[evvault]\nkey_file=key\n',
                         '[evvault]\nkey_file=key\ndatabase_file=key\n',
                         '[evvault]\nkey_file=../key\ndatabase_file=data\n'):
                settings.write_text(body)
                with self.assertRaises(VaultConfigurationError):
                    VaultConfig.load(settings)
            settings.write_text('[evvault]\nkey_file=key\ndatabase_file=data\n')
            config = VaultConfig.load(settings)
            self.assertEqual(config.key_file, root / 'key')
            with self.assertRaises(VaultConfigurationError):
                config.require_separate_files(root / 'data')

    def test_packaged_example_matches_definition(self):
        from importlib.resources import files
        import configparser
        from evvault.config import SECTION, SETTINGS
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(files('evvault').joinpath('settings.ini.example').read_text())
        self.assertEqual(set(parser[SECTION]), set(SETTINGS))
