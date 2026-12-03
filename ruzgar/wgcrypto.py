# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""WireGuard anahtar üretimi (X25519) — harici araç gerektirmez."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)


@dataclass(frozen=True)
class KeyPair:
    """WireGuard anahtar çifti, base64 (44 karakter) biçiminde."""

    private_key: str
    public_key: str


def b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64decode(value: str) -> bytes:
    """Base64 çöz. Eksik dolgu (padding) tolere edilir — wgcf/WireGuard
    dosyaları elle düzenlendiğinde son '=' karakteri düşebiliyor."""
    text = value.strip()
    if not text:
        raise ValueError("boş anahtar")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, validate=True)


def generate_keypair() -> KeyPair:
    """Yeni bir Curve25519 anahtar çifti üretir."""
    private_key = X25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return KeyPair(b64encode(private_raw), b64encode(public_raw))


def public_from_private(private_key: str) -> str:
    """Base64 özel anahtardan açık anahtarı türetir."""
    key = X25519PrivateKey.from_private_bytes(b64decode(private_key))
    return b64encode(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )


def is_valid_key(value: str) -> bool:
    """Geçerli bir base64 X25519 anahtarı mı (32 byte)?"""
    try:
        return len(b64decode(value.strip())) == 32
    except Exception:
        return False


def random_hex(nbytes: int = 8) -> str:
    return os.urandom(nbytes).hex()


def _unused(_: X25519PublicKey) -> None:  # pragma: no cover - tip ipucu importunu korur
    return None
