#!/usr/bin/env python3
"""Refuse a release build whose app/trust/production.json can't open encrypted workspaces.

CI builds release variants with an empty key all the time; only release.yml calls this.
"""
import base64
import binascii
import json
import sys
from pathlib import Path

KEY_PREFIX = b'mldsa65+ed25519\0'
KEY_LENGTH = len(KEY_PREFIX) + 1952 + 32


def load(path: Path) -> dict:
    try:
        keys = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise SystemExit(f'Cannot read {path}: {error}')
    if not isinstance(keys, dict):
        raise SystemExit(f'{path} must hold one JSON object')
    return keys


def check_key(path: Path, name: str, value) -> None:
    try:
        raw = base64.b64decode(value, validate=True) if isinstance(value, str) else b''
    except (binascii.Error, ValueError):
        raw = b''
    if len(raw) != KEY_LENGTH or not raw.startswith(KEY_PREFIX):
        raise SystemExit(f'{path}: {name} is not a witness public key')


def check(production: Path, staging: Path) -> None:
    keys, test_keys = load(production), load(staging)
    if not keys.get('witness_key'):
        raise SystemExit(f'{production}: witness_key is empty; this build could open no encrypted files')
    test_values = {test_keys.get('witness_key'), test_keys.get('seen_witness_key')} - {'', None}
    for name in ('witness_key', 'seen_witness_key'):
        if value := keys.get(name):
            check_key(production, name, value)
            if value in test_values:
                raise SystemExit(f'{production}: {name} is a staging key')
    print(f'{production}: the witness key is set and is not a staging key.')
    if not keys.get('seen_witness_key'):
        print(f'{production}: seen_witness_key is empty; the app is built for a server without a second witness.')


if __name__ == '__main__':
    check(Path(sys.argv[1]), Path(sys.argv[2]))
