// Runs the attack off the main thread with WebCrypto, so the page's counter stays live.
// Browsers' crypto.subtle does SHA-1/256/512 and PBKDF2, but not MD5 (deliberately dropped
// as insecure) -- which is itself part of the lesson.
import { mangle, bruteForce, mask } from "./hashfall.js";

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

const WEBCRYPTO = { sha1: "SHA-1", sha256: "SHA-256", sha512: "SHA-512" };
async function sha(algo, text) {
  return hex(await crypto.subtle.digest(WEBCRYPTO[algo] || algo, enc.encode(text)));
}

async function pbkdf2(text, saltHex, iterations) {
  const salt = Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(text), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return hex(bits);
}

function makeGuesses(plan, words) {
  if (plan.kind === "words") return mangle(plan.mangle ? words : words.map((w) => w)); // list handled below
  if (plan.kind === "brute") {
    const charset = [...plan.sets].map((c) => ({ l: "abcdefghijklmnopqrstuvwxyz", u: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", d: "0123456789", s: "!@#$%^&*()-_=+" }[c] || c)).join("");
    return bruteForce(charset, plan.max, plan.min || 1);
  }
  if (plan.kind === "mask") return mask(plan.pattern);
}

onmessage = async (e) => {
  const { target, algo, plan, words, limit } = e.data;
  const verify = algo === "pbkdf2"
    ? (() => { const [, iter, salt] = target.split("$"); return (g) => pbkdf2(g, salt, +iter).then((h) => h === target.split("$")[3]); })()
    : (g) => sha(algo, g).then((h) => h === target);

  let guesses;
  if (plan.kind === "words") guesses = plan.mangle ? mangle(words) : words[Symbol.iterator]();
  else guesses = makeGuesses(plan, words);

  const start = performance.now();
  let n = 0, lastPost = 0;
  for (const g of guesses) {
    n++;
    if (await verify(g)) { postMessage({ done: true, found: g, guesses: n, seconds: (performance.now() - start) / 1000 }); return; }
    if (limit && n >= limit) break;
    const now = performance.now();
    if (now - lastPost > 60) { lastPost = now; postMessage({ progress: true, guesses: n, seconds: (now - start) / 1000, last: g }); }
  }
  postMessage({ done: true, found: null, guesses: n, seconds: (performance.now() - start) / 1000, exhausted: !limit || n < limit });
};
