"""Public maintenance commands against disposable files, without portal startup."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from pydewo.agent.lib.private_files import create_private_directory


class VaultCliTests(TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.root = Path(directory) / 'private'
        create_private_directory(self.root)
        self.settings = self.root / 'vault.ini'
        self.settings.write_text('[evvault]\ndatabase_file=vault.db\nkey_file=vault.key\n')

    def command(self, *args):
        return subprocess.run([sys.executable, '-m', 'evvault.cli', *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def test_initialize_verify_backup_rotate_and_restore_pair(self):
        result = self.command('keygen', '--destination', self.root / 'vault.key')
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.command('init', '--settings', self.settings, '--operator', 'test')
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.command('verify', '--settings', self.settings)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('0 encrypted values', result.stdout)
        self.assertEqual(self.command('keygen', '--destination', self.root / 'new.key').returncode, 0)
        result = self.command('rotate-key', '--settings', self.settings, '--new-key-file', self.root / 'new.key',
                              '--backup', self.root / 'backup.db', '--operator', 'test', '--service-stopped')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.command('verify', '--settings', self.settings).returncode, 0)
        self.settings.write_text('[evvault]\ndatabase_file=vault.db\nkey_file=new.key\n')
        self.assertEqual(self.command('verify', '--settings', self.settings).returncode, 0)
        self.settings.write_text('[evvault]\ndatabase_file=backup.db\nkey_file=vault.key\n')
        self.assertEqual(self.command('verify', '--settings', self.settings).returncode, 0)

    def test_missing_prerequisites_do_not_create_resources(self):
        result = self.command('init', '--settings', self.settings, '--operator', 'test')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'vault.db').exists())
        self.assertFalse((self.root / 'vault.key').exists())
        result = self.command('keygen', '--destination', self.root / 'missing' / 'key')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'missing').exists())

    def test_refused_overwrites_preserve_existing_key_and_database(self):
        key = self.root / 'vault.key'
        self.assertEqual(self.command('keygen', '--destination', key).returncode, 0)
        previous = key.read_bytes()
        self.assertNotEqual(self.command('keygen', '--destination', key).returncode, 0)
        self.assertEqual(key.read_bytes(), previous)
        self.assertEqual(self.command('init', '--settings', self.settings, '--operator', 'test').returncode, 0)
        self.assertNotEqual(self.command('init', '--settings', self.settings, '--operator', 'test').returncode, 0)
        self.assertEqual(self.command('verify', '--settings', self.settings).returncode, 0)
