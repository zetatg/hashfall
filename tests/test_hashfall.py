import io
import sys
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hashfall import attack, hashes  # noqa: E402
from hashfall.__main__ import main  # noqa: E402


class Hashes(unittest.TestCase):
    def test_fast_hashes_match_known_vectors(self):
        self.assertEqual(hashes.fast_hash("md5", "abc"), "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(hashes.fast_hash("sha1", "abc"), "a9993e364706816aba3e25717850c26c9cd0d89d")
        self.assertEqual(hashes.fast_hash("sha256", "abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_slow_hashes_verify_and_salt(self):
        for maker in (hashes.scrypt_hash, hashes.pbkdf2_hash):
            h1, h2 = maker("secret"), maker("secret")
            self.assertNotEqual(h1, h2)  # random salt
            self.assertTrue(hashes.slow_verify(h1, "secret"))
            self.assertFalse(hashes.slow_verify(h1, "Secret"))
            self.assertTrue(hashes.is_slow(h1))

    def test_bad_inputs(self):
        with self.assertRaises(ValueError):
            hashes.fast_hash("md4", "x")
        with self.assertRaises(ValueError):
            hashes.slow_verify("not-a-hash", "x")
        self.assertFalse(hashes.is_slow("abc123"))


class Attacks(unittest.TestCase):
    def test_dictionary_finds_common_password(self):
        target = hashes.fast_hash("sha256", "hunter2")
        r = attack.run(target, attack.from_wordlist(["admin", "password", "hunter2"], mangle=False))
        self.assertEqual(r.found, "hunter2")
        self.assertEqual(r.guesses, 3)
        self.assertFalse(r.exhausted)

    def test_mangling_catches_predictable_variants(self):
        target = hashes.fast_hash("md5", "Dragon2024")
        r = attack.run(target, attack.from_wordlist(["dragon"], mangle=True))
        self.assertEqual(r.found, "Dragon2024")
        r2 = attack.run(target, attack.from_wordlist(["dragon"], mangle=False))
        self.assertIsNone(r2.found)
        self.assertTrue(r2.exhausted)

    def test_brute_force_short_password(self):
        target = hashes.fast_hash("sha1", "7a3")
        r = attack.run(target, attack.brute_force("0123456789abcdefghijklmnopqrstuvwxyz", 3))
        self.assertEqual(r.found, "7a3")

    def test_brute_force_exhausts_without_match(self):
        target = hashes.fast_hash("md5", "toolong")
        r = attack.run(target, attack.brute_force("ab", 3))
        self.assertIsNone(r.found)
        self.assertTrue(r.exhausted)
        self.assertEqual(r.guesses, 2 + 4 + 8)

    def test_mask(self):
        target = hashes.fast_hash("sha256", "Cat42")
        r = attack.run(target, attack.mask("?u?l?l?d?d"))
        self.assertEqual(r.found, "Cat42")
        self.assertEqual(attack.mask_size("?u?l?l?d?d"), 26 * 26 * 26 * 10 * 10)
        with self.assertRaises(ValueError):
            list(attack.mask("?z"))

    def test_keyspace_size(self):
        self.assertEqual(attack.keyspace_size("ab", 3), 2 + 4 + 8)
        self.assertEqual(attack.keyspace_size("0123456789", 4, 4), 10000)

    def test_algorithm_detection(self):
        self.assertEqual(attack.algorithm_of(hashes.fast_hash("md5", "x")), "md5")
        self.assertEqual(attack.algorithm_of(hashes.fast_hash("sha512", "x")), "sha512")
        self.assertEqual(attack.algorithm_of(hashes.scrypt_hash("x", 12)), "scrypt")
        with self.assertRaises(ValueError):
            attack.algorithm_of("xyz")

    def test_slow_hash_resists(self):
        # A slow hash is dramatically slower to attack than a fast one. Measure it.
        pw = "hunter2"
        fast = hashes.fast_hash("sha256", pw)
        slow = hashes.scrypt_hash(pw, log_n=12)
        words = ["a", "b", "c", "d", pw]
        rf = attack.run(fast, attack.from_wordlist(words, mangle=False))
        rs = attack.run(slow, attack.from_wordlist(words, mangle=False))
        self.assertEqual(rf.found, rs.found, pw)
        self.assertLess(rf.seconds, rs.seconds)

    def test_progress_callback(self):
        seen = []
        attack.run(hashes.fast_hash("md5", "zzzzz"), attack.brute_force("abc", 6),
                   limit=200, on_progress=lambda n, s: seen.append(n), progress_every=50)
        self.assertEqual(seen, [50, 100, 150])


class Cli(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def test_hash_and_crack_roundtrip(self):
        code, text = self.run_cli("hash", "sha256", "hunter2")
        digest = text.strip()
        self.assertEqual(len(digest), 64)
        code, text = self.run_cli("crack", digest, "--words", "-")
        self.assertEqual(code, 0)
        self.assertIn('CRACKED: "hunter2"', text)

    def test_crack_fails_cleanly(self):
        code, text = self.run_cli("crack", hashes.fast_hash("md5", "zzqqzz"), "--brute", "a", "--max", "3")
        self.assertEqual(code, 1)
        self.assertIn("Not found", text)

    def test_bad_hash_is_reported(self):
        code, text = self.run_cli("crack", "nothex", "--words", "-")
        self.assertEqual(code, 2)
        self.assertIn("not a hex", text)

    def test_demo_runs(self):
        code, text = self.run_cli("demo", "password")
        self.assertEqual(code, 0)
        self.assertIn("md5", text)
        self.assertIn("scrypt", text)
        self.assertIn("faster than scrypt", text)


if __name__ == "__main__":
    unittest.main()
