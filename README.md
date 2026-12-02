# hashfall

An **educational** demonstration of why passwords must never be stored with a fast hash.
Give it a password and it stores it two ways, then attacks both: a fast hash (MD5 / SHA-256)
falls almost instantly, while a slow hash (scrypt / PBKDF2) holds. Same password, wildly
different outcomes.

> **Scope:** hashfall only ever attacks hashes you generate on your own machine. It has no
> network features and cannot be pointed at a website, a login form, or anyone's account.
> It is a teaching tool about password *storage*, which is why slow hashes exist.

**Live demo:** https://zetatg.github.io/hashfall/ (runs entirely in your browser)

![hashfall: SHA-256 cracked in 23 ms, PBKDF2 survived at 31 guesses/sec](docs/screenshot.png)

## The demo

```
$ python -m hashfall demo
Storing the password "hunter2" four ways, then attacking each with the
built-in common-password list. Same password, very different outcomes.

md5      cracked in 869 microseconds · 1M guesses/sec
sha256   cracked in 778 microseconds · 1M guesses/sec
pbkdf2   cracked in 16 seconds · 60 guesses/sec
scrypt   cracked in 18 seconds · 27 guesses/sec

MD5 was tried about 42,000x faster than scrypt.
Lesson: never store passwords with a fast hash. Use bcrypt, scrypt or argon2,
each with a per-password salt and a high work factor.
```

## Commands

```
hashfall demo [PASSWORD]              the comparison above
hashfall hash sha256 hunter2          print a hash
hashfall crack <hash> --words -       dictionary attack with the built-in common-password list
hashfall crack <hash> --words FILE    dictionary attack from your own wordlist
hashfall crack <hash> --brute ld --max 5    brute force: lowercase + digits, up to 5 chars
hashfall crack <hash> --mask '?u?l?l?l?d?d?d?d'   mask attack, e.g. Word2024 shapes
```

- **Targets:** a hex MD5/SHA-1/SHA-256/SHA-512 digest, or a `scrypt$…` / `pbkdf2$…` string that `hashfall hash` produced.
- **Dictionary attacks** also try the predictable mangles real crackers use — capitalising, and appending a digit, a `!`, or a recent year — combined, so `dragon` also catches `Dragon2024`.
- **Mask tokens:** `?l` lowercase, `?u` uppercase, `?d` digit, `?s` symbol; any other character is literal.
- Live guess counter and rate while an attack runs in a terminal.

## What it teaches

| | Fast hash (MD5, SHA-256) | Slow hash (scrypt, PBKDF2, bcrypt, argon2) |
|---|---|---|
| Built to be | fast | deliberately slow |
| Guesses/sec on a laptop | millions | tens |
| Per-password salt | usually missing | built in |
| Safe for passwords? | **no** | yes, with a high work factor |

The slow-hash difference isn't a trick of this tool — it's the entire reason bcrypt, scrypt,
PBKDF2 and argon2 exist. hashfall just lets you feel it.

## Code

```
hashfall/hashes.py   the hash functions, fast and slow (stdlib only: hashlib)
hashfall/attack.py   dictionary / brute-force / mask generators and the attack loop
hashfall/__main__.py the CLI
docs/                the browser demo (SHA-256 vs PBKDF2 via WebCrypto, in a Web Worker)
tests/               unit tests (Python) and guess-generator tests (Node)
```

No dependencies. The browser demo and the CLI share the same guess-generation logic, and a
test checks they agree.

```
python -m unittest discover -s tests -v     # Python
node --test "tests/*.test.mjs"              # browser logic (needs Node 18+)
```

## License

MIT
