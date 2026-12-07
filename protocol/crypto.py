"""Cryptographic primitives for the SealedAsyncInvite protocol.

Every cryptographic operation in this project goes through the `cryptography`
library.  Nothing is hand-rolled.

    Ed25519            -> signatures (identity keys, device keys, proofs)
    X25519             -> ECDH (sealing invitations, session key agreement)
    HKDF-SHA256        -> key derivation
    ChaCha20-Poly1305  -> authenticated encryption
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --------------------------------------------------------------------------- #
# Encoding helpers
# --------------------------------------------------------------------------- #


def b64e(raw: bytes) -> str:
    """URL-safe base64 without padding (compact, JSON friendly)."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def canonical(obj: Any) -> bytes:
    """Deterministic byte encoding used for every signature and AAD.

    Signatures must cover exactly the same bytes on both sides, so the
    serialisation is canonical: sorted keys, no whitespace, UTF-8.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def short_hash(data: bytes, length: int = 10) -> str:
    """Human readable fingerprint, e.g. ``a3f9c1d2e4``."""
    return hashlib.sha256(data).hexdigest()[:length]


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


# --------------------------------------------------------------------------- #
# Ed25519 — signatures
# --------------------------------------------------------------------------- #


def new_ed25519() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def ed_pub_bytes(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def ed_pub_from_bytes(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)


def sign(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    return private_key.sign(data)


def verify(public_key: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    """Constant-time-ish verification that never raises on bad input."""
    try:
        public_key.verify(signature, data)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# X25519 — key agreement
# --------------------------------------------------------------------------- #


def new_x25519() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def x_pub_bytes(key: X25519PrivateKey | X25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, X25519PrivateKey) else key
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def x_pub_from_bytes(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


def ecdh(private_key: X25519PrivateKey, peer_public: X25519PublicKey) -> bytes:
    return private_key.exchange(peer_public)


# --------------------------------------------------------------------------- #
# HKDF-SHA256 — key derivation
# --------------------------------------------------------------------------- #


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


# --------------------------------------------------------------------------- #
# ChaCha20-Poly1305 — authenticated encryption
# --------------------------------------------------------------------------- #


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
