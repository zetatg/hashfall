"""The attacks. Each one tries guesses against a single hash and stops when it wins.

This is what a real attacker does to a stolen password database offline: run billions
of guesses against the leaked hashes. The point of the tool is to feel how fast that
is for a fast hash, and how it falls apart for a slow one.
"""
from __future__ import annotations

import itertools
import string
import time
from collections.abc import Iterator
from dataclasses import dataclass

from . import hashes

CHARSETS = {
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "d": string.digits,
    "s": "!@#$%^&*()-_=+",
}


@dataclass
class Result:
    found: str | None
    guesses: int
    seconds: float
    exhausted: bool  # True if the whole keyspace was tried without a hit

    @property
    def rate(self) -> float:
        return self.guesses / self.seconds if self.seconds > 0 else 0.0


def _checker(target: str):
    """Return (verify_fn, algorithm_label) for a target hash."""
    if hashes.is_slow(target):
        return (lambda g: hashes.slow_verify(target, g)), target.split("$", 1)[0]
    target = target.strip().lower()
    byname = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
    algo = byname.get(len(target))
    if not algo or any(c not in "0123456789abcdef" for c in target):
        raise ValueError("target is not a hex MD5/SHA hash or a scrypt/pbkdf2 string")
    return (lambda g: hashes.fast_hash(algo, g) == target), algo


def run(target: str, guesses: Iterator[str], *, limit: int | None = None,
        on_progress=None, progress_every: int = 50_000) -> Result:
    verify, _ = _checker(target)
    start = time.perf_counter()
    n = 0
    for guess in guesses:
        n += 1
        if verify(guess):
            return Result(guess, n, time.perf_counter() - start, False)
        if limit and n >= limit:
            return Result(None, n, time.perf_counter() - start, False)
        if on_progress and n % progress_every == 0:
            on_progress(n, time.perf_counter() - start)
    return Result(None, n, time.perf_counter() - start, True)


def algorithm_of(target: str) -> str:
    return _checker(target)[1]


# ---- guess generators ----

def from_wordlist(words, mangle: bool = True) -> Iterator[str]:
    """Dictionary attack. With mangling, also tries the cheap tricks everyone uses:
    Capitalising, and appending a digit or a year."""
    for raw in words:
        w = raw.rstrip("\n")
        if not w:
            continue
        yield w
        if not mangle:
            continue
        # The cheap rules real crackers always try: change the case, and tack a digit,
        # a year or a "!" on the end -- combined, so "dragon" also yields "Dragon2024".
        seen = {w}
        bases = {w, w.capitalize(), w.upper()}
        suffixes = ["", "!"] + list("0123456789") + [str(y) for y in range(2015, 2027)]
        for base in bases:
            for suf in suffixes:
                v = base + suf
                if v not in seen:
                    seen.add(v)
                    yield v


def brute_force(charset: str, max_len: int, min_len: int = 1) -> Iterator[str]:
    """Every combination, shortest first. This is the keyspace that explodes."""
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def mask(pattern: str) -> Iterator[str]:
    """Hashcat-style mask: ?l lowercase, ?u upper, ?d digit, ?s symbol, other chars literal.
    e.g. ?u?l?l?l?d?d?d?d -> 'Word2024' shapes."""
    slots = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "?" and i + 1 < len(pattern):
            key = pattern[i + 1]
            if key not in CHARSETS:
                raise ValueError(f"unknown mask token ?{key} (use ?l ?u ?d ?s)")
            slots.append(CHARSETS[key])
            i += 2
        else:
            slots.append(pattern[i])
            i += 1
    for combo in itertools.product(*slots):
        yield "".join(combo)


def keyspace_size(charset: str, max_len: int, min_len: int = 1) -> int:
    return sum(len(charset) ** n for n in range(min_len, max_len + 1))


def mask_size(pattern: str) -> int:
    total = 1
    i = 0
    while i < len(pattern):
        if pattern[i] == "?" and i + 1 < len(pattern):
            total *= len(CHARSETS.get(pattern[i + 1], " "))
            i += 2
        else:
            i += 1
    return total
