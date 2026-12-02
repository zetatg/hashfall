"""The hash functions we demonstrate, fast and slow.

Fast hashes are the mistake: they're built to be quick, which is exactly what an
attacker wants. Slow hashes (here: scrypt and PBKDF2, both in Python's standard
library) are deliberately expensive, so each guess costs real time.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

FAST = ("md5", "sha1", "sha256", "sha512")


def fast_hash(name: str, text: str) -> str:
    if name not in FAST:
        raise ValueError(f"unknown fast hash '{name}' (one of: {', '.join(FAST)})")
    return hashlib.new(name, text.encode("utf-8")).hexdigest()


# Slow hashes carry their parameters and salt inside the string, like real password
# hashes do, so a verifier needs only the stored value.

@dataclass(frozen=True)
class SlowParams:
    name: str
    cost: int  # scrypt log2(n); pbkdf2 iterations


def scrypt_hash(text: str, log_n: int = 14, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(text.encode(), salt=salt, n=1 << log_n, r=8, p=1, dklen=32)
    return f"scrypt${log_n}${salt.hex()}${dk.hex()}"


def pbkdf2_hash(text: str, iterations: int = 200_000, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", text.encode(), salt, iterations)
    return f"pbkdf2${iterations}${salt.hex()}${dk.hex()}"


def slow_verify(stored: str, guess: str) -> bool:
    """Constant-time check of a guess against a slow-hash string."""
    try:
        kind, cost, salt_hex, want = stored.split("$")
        salt = bytes.fromhex(salt_hex)
        if kind == "scrypt":
            got = hashlib.scrypt(guess.encode(), salt=salt, n=1 << int(cost), r=8, p=1, dklen=len(want) // 2)
        elif kind == "pbkdf2":
            got = hashlib.pbkdf2_hmac("sha256", guess.encode(), salt, int(cost), dklen=len(want) // 2)
        else:
            raise ValueError(f"unknown slow hash '{kind}'")
    except (ValueError, AttributeError) as e:
        raise ValueError(f"not a valid slow hash: {e}") from e
    return hmac.compare_digest(got, bytes.fromhex(want))


def is_slow(value: str) -> bool:
    return value.split("$", 1)[0] in ("scrypt", "pbkdf2")


def make(algorithm: str, text: str) -> str:
    """One entry point the CLI and tests use."""
    if algorithm in FAST:
        return fast_hash(algorithm, text)
    if algorithm == "scrypt":
        return scrypt_hash(text)
    if algorithm == "pbkdf2":
        return pbkdf2_hash(text)
    raise ValueError(f"unknown algorithm '{algorithm}'")
