"""Explicit offline vault maintenance; does not start or configure a portal."""
import argparse
from pathlib import Path

from .config import VaultConfig
from .crypto import VaultCipher
from .models import VaultError, validate_operator
from .storage import VaultStore


def operator_label(value):
    try:
        return validate_operator(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def main(argv=None, *, load_config=VaultConfig.load, migrate_grants=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    keygen = commands.add_parser('keygen', help='Create one new private key file; never overwrite.')
    keygen.add_argument('--destination', required=True, type=Path)
    if migrate_grants is not None:
        migrate = commands.add_parser('migrate-bundle-grants', help='Enroll the Vault or move existing bundle grants to evauth.')
        migrate.add_argument('--settings', required=True, type=Path)
        migrate.add_argument('--operator', required=True, type=operator_label)
        migrate.add_argument('--service-stopped', action='store_true', required=True,
                             help='Confirm that every process writing to this instance has stopped.')
    for name in ('init', 'verify', 'backup', 'rotate-key'):
        command = commands.add_parser(name)
        command.add_argument('--settings', required=True, type=Path)
        if name in ('init', 'rotate-key'):
            command.add_argument('--operator', required=True, type=operator_label)
        if name == 'backup':
            command.add_argument('--destination', required=True, type=Path)
        if name == 'rotate-key':
            command.add_argument('--new-key-file', required=True, type=Path)
            command.add_argument('--backup', required=True, type=Path)
            command.add_argument('--service-stopped', action='store_true', required=True,
                                 help='Confirm every process using this vault has been stopped.')
    args = parser.parse_args(argv)
    try:
        if args.command == 'keygen':
            VaultCipher.generate_key_file(args.destination.absolute())
            print('Created the private vault key file.')
            return 0
        config = load_config(args.settings)
        cipher = VaultCipher.from_file(config.key_file)
        if args.command == 'init':
            VaultStore.initialize(config.database_file, cipher, operator=args.operator)
            print('Initialized the vault database.')
            return 0
        store = VaultStore.open(config.database_file, cipher)
        if args.command == 'migrate-bundle-grants':
            migrate_grants(store, args.settings, args.operator)
            print('Verified the Vault bundle grant directory in the configured evauth database.')
        elif args.command == 'verify':
            print(f'Verified the vault and {store.verify(cipher)} encrypted values.')
        elif args.command == 'backup':
            count = store.backup(args.destination.absolute(), cipher)
            print(f'Verified backup with {count} encrypted values. Retain its matching key separately.')
        elif args.command == 'rotate-key':
            new_path = args.new_key_file.absolute()
            config.require_separate_files(new_path, args.backup.absolute())
            new_cipher = VaultCipher.from_file(new_path)
            store.backup(args.backup.absolute(), cipher)
            store.rotate_key(cipher, new_cipher, operator=args.operator)
            store.verify(new_cipher)
            print('Rotated the vault key. Set key_file to the new key before restarting. '
                  'Keep the old key for the verified backup.')
        return 0
    except (VaultError, OSError, ValueError) as error:
        parser.exit(2, f'Vault operation failed: {error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
