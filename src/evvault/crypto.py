"""Authenticated envelopes for bounded credential values; no key derivation."""
import json
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from pydewo.agent.lib.private_files import create_private_file, read_private_file

from .models import VaultConfigurationError, VaultIntegrityError, validate_value


class VaultCipher:
    def __init__(self, key: bytes):
        try:
            self._fernet = Fernet(key)
        except (ValueError, TypeError):
            raise VaultConfigurationError('Invalid vault key format.') from None

    @classmethod
    def from_file(cls, path: Path):
        try:
            key = read_private_file(path, 128).strip()
        except (OSError, ValueError):
            raise VaultConfigurationError('Cannot read the vault key; check its path and private permissions.') from None
        return cls(key)

    @staticmethod
    def generate_key_file(path: Path) -> None:
        create_private_file(path, Fernet.generate_key() + b'\n')

    def _encrypt(self, envelope: dict) -> bytes:
        return self._fernet.encrypt(json.dumps(envelope, ensure_ascii=True, separators=(',', ':')).encode())

    def _decrypt(self, token: bytes, context: dict) -> dict:
        try:
            envelope = json.loads(self._fernet.decrypt(token))
            if not isinstance(envelope, dict) or any(envelope.get(k) != v for k, v in context.items()):
                raise ValueError
        except (InvalidToken, ValueError, TypeError, UnicodeError):
            raise VaultIntegrityError('The vault key or encrypted record is invalid.') from None
        return envelope

    def key_check(self, vault_id: str) -> bytes:
        return self._encrypt({'format': 1, 'purpose': 'key-check', 'vault': vault_id})

    def verify_key(self, vault_id: str, token: bytes) -> None:
        self._decrypt(token, {'format': 1, 'purpose': 'key-check', 'vault': vault_id})

    def encrypt_value(self, vault_id: str, entry_id: str, version: int, value: str) -> bytes:
        validate_value(value)
        return self._encrypt({'format': 1, 'purpose': 'entry', 'vault': vault_id,
                              'entry': entry_id, 'version': version, 'value': value})

    def decrypt_value(self, vault_id: str, entry_id: str, version: int, token: bytes) -> str:
        envelope = self._decrypt(token, {'format': 1, 'purpose': 'entry', 'vault': vault_id,
                                         'entry': entry_id, 'version': version})
        try:
            return validate_value(envelope['value'])
        except (KeyError, ValueError):
            raise VaultIntegrityError('The encrypted record has an invalid value.') from None
