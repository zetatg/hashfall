"""hashfall CLI.

  hashfall demo                         run the headline comparison (fast vs slow hash)
  hashfall hash sha256 hunter2          print a hash
  hashfall crack <hash> --words FILE    dictionary attack
  hashfall crack <hash> --brute ld --max 5
  hashfall crack <hash> --mask '?u?l?l?l?d?d?d?d'

Everything is local. The hashes you crack are ones you (or 'hash') just made.
"""
import argparse
import sys
import time

from . import __version__, attack, hashes
from .wordlist import COMMON


def human(n):
    for unit in ("", "K", "M", "B", "T"):
        if abs(n) < 1000:
            return f"{n:,.0f}{unit}" if unit else f"{n:,.0f}"
        n /= 1000
    return f"{n:,.0f}P"


def human_time(seconds):
    if seconds < 1e-3:
        return f"{seconds * 1e6:.0f} microseconds"
    if seconds < 1:
        return f"{seconds * 1e3:.0f} ms"
    for unit, size in (("years", 31557600), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= size:
            return f"{seconds / size:,.1f} {unit}"
    return f"{seconds:.2f} seconds"


def show_result(target, r, out):
    algo = attack.algorithm_of(target)
    if r.found is not None:
        out.write(f"\nCRACKED: \"{r.found}\"\n")
    elif r.exhausted:
        out.write("\nNot found: tried the whole keyspace without a match.\n")
    else:
        out.write("\nNot found within the limit.\n")
    out.write(f"  algorithm   {algo}\n")
    out.write(f"  guesses     {human(r.guesses)} ({r.guesses:,})\n")
    out.write(f"  time        {human_time(r.seconds)}\n")
    out.write(f"  rate        {human(r.rate)} guesses/sec\n")


def live_progress(out):
    def cb(n, secs):
        out.write(f"\r  {human(n)} guesses, {human(n / secs if secs else 0)}/s ...")
        out.flush()
    return cb


def cmd_hash(args, out):
    out.write(hashes.make(args.algorithm, args.text) + "\n")
    return 0


def cmd_crack(args, out):
    target = args.target.strip()
    if args.words:
        words = COMMON if args.words == "-" else open(args.words, encoding="utf-8", errors="ignore")
        guesses = attack.from_wordlist(words, mangle=not args.no_mangle)
        plan = "built-in common-password list" if args.words == "-" else f"wordlist {args.words}"
    elif args.brute:
        charset = "".join(attack.CHARSETS.get(c, c) for c in args.brute)
        guesses = attack.brute_force(charset, args.max, args.min)
        size = attack.keyspace_size(charset, args.max, args.min)
        plan = f"brute force over {len(charset)} chars up to length {args.max} ({human(size)} combinations)"
    elif args.mask:
        guesses = attack.mask(args.mask)
        plan = f"mask {args.mask} ({human(attack.mask_size(args.mask))} combinations)"
    else:
        raise ValueError("choose an attack: --words, --brute or --mask")
    out.write(f"Attacking {attack.algorithm_of(target)} hash with {plan}.\n")
    r = attack.run(target, guesses, limit=args.limit,
                   on_progress=live_progress(out) if out.isatty() else None)
    if out.isatty():
        out.write("\r" + " " * 60 + "\r")
    show_result(target, r, out)
    return 0 if r.found is not None else 1


def cmd_demo(args, out):
    password = args.password
    out.write(f"Storing the password \"{password}\" four ways, then attacking each with the\n")
    out.write("built-in common-password list. Same password, very different outcomes.\n\n")
    rows = []
    for algo in ("md5", "sha256", "pbkdf2", "scrypt"):
        stored = (hashes.scrypt_hash(password, log_n=13) if algo == "scrypt"
                  else hashes.pbkdf2_hash(password, iterations=100_000) if algo == "pbkdf2"
                  else hashes.make(algo, password))
        shown = stored if len(stored) < 50 else stored[:47] + "..."
        r = attack.run(stored, attack.from_wordlist(COMMON, mangle=True))
        rows.append((algo, shown, r))
        out.write(f"{algo:8} {shown}\n")
        verdict = f"cracked in {human_time(r.seconds)}" if r.found else "survived the list"
        out.write(f"         {verdict} · {human(r.rate)} guesses/sec\n\n")
    fast = next(r for a, _, r in rows if a == "md5")
    slow = next(r for a, _, r in rows if a == "scrypt")
    if fast.rate and slow.rate:
        out.write(f"MD5 was tried about {fast.rate / slow.rate:,.0f}x faster than scrypt.\n")
    out.write("Lesson: never store passwords with a fast hash. Use bcrypt, scrypt or argon2,\n")
    out.write("each with a per-password salt and a high work factor.\n")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hashfall", description="See how fast weak password hashes fall (offline, educational).")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="headline comparison of fast vs slow hashes")
    d.add_argument("password", nargs="?", default="hunter2", help="password to store and attack (default: hunter2)")

    h = sub.add_parser("hash", help="print a hash of some text")
    h.add_argument("algorithm", choices=(*hashes.FAST, "scrypt", "pbkdf2"))
    h.add_argument("text")

    c = sub.add_parser("crack", help="attack one hash")
    c.add_argument("target", help="the hash (hex MD5/SHA, or a scrypt/pbkdf2 string)")
    c.add_argument("--words", metavar="FILE", help="dictionary attack from FILE, or - for the built-in list")
    c.add_argument("--no-mangle", action="store_true", help="don't try capitalised / with-digit variants")
    c.add_argument("--brute", metavar="SET", help="brute force; SET is chars like 'ld' (l u d s) or literals")
    c.add_argument("--min", type=int, default=1)
    c.add_argument("--max", type=int, default=6)
    c.add_argument("--mask", metavar="PATTERN", help="mask attack, e.g. '?u?l?l?l?d?d?d?d'")
    c.add_argument("--limit", type=int, help="give up after this many guesses")

    args = ap.parse_args(argv)
    funcs = {"demo": cmd_demo, "hash": cmd_hash, "crack": cmd_crack}
    try:
        return funcs[args.cmd](args, sys.stdout)
    except (ValueError, OSError) as e:
        print(f"hashfall: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    sys.exit(main())
