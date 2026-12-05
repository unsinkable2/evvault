"""Explicit vault settings; independent of the portal host's current schema."""
import configparser
from dataclasses import dataclass
from pathlib import Path

from .models import VaultConfigurationError


SECTION = 'evvault'
SETTINGS = ('database_file', 'key_file')


@dataclass(frozen=True)
class VaultConfig:
    section = SECTION
    database_file: Path
    key_file: Path

    def __post_init__(self):
        for path in (self.database_file, self.key_file):
            if not isinstance(path, Path) or not path.is_absolute() or '..' in path.parts:
                raise VaultConfigurationError('Vault paths must be absolute without parent traversal.')
        self.require_separate_files()

    def require_separate_files(self, *other_files: Path) -> None:
        paths = (self.database_file, self.key_file, *other_files)
        if len({path.resolve() for path in paths}) != len(paths):
            raise VaultConfigurationError('Vault data, key and application database files must be separate.')
        for index, path in enumerate(paths):
            for other in paths[index + 1:]:
                if path.exists() and other.exists() and path.samefile(other):
                    raise VaultConfigurationError('Vault files must not refer to the same underlying file.')

    @classmethod
    def from_parser(cls, parser: configparser.ConfigParser, filename: Path):
        if parser.defaults() or not parser.has_section(cls.section):
            raise VaultConfigurationError(f'Explicit [{cls.section}] settings are required.')
        values = dict(parser[cls.section])
        if set(values) != set(SETTINGS):
            raise VaultConfigurationError(f'[{cls.section}] requires exactly database_file and key_file.')
        paths = {}
        for name in SETTINGS:
            value = values[name]
            if not value.strip() or any(c in value for c in '\r\n\x00'):
                raise VaultConfigurationError(f'[{SECTION}] {name} requires a single-line path.')
            path = Path(value)
            if '..' in path.parts or (not path.is_absolute() and (path.drive or path.root)):
                raise VaultConfigurationError(f'[{SECTION}] {name} requires an ordinary path.')
            paths[name] = filename.absolute().parent / path
        return cls(**paths)

    @classmethod
    def load(cls, filename: Path):
        parser = configparser.ConfigParser(interpolation=None)
        try:
            with filename.open(encoding='utf-8') as source:
                parser.read_file(source)
            return cls.from_parser(parser, filename)
        except (OSError, configparser.Error):
            raise VaultConfigurationError('Cannot read the vault settings file.') from None
