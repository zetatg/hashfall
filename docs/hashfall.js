// Shared guess-generation logic, matching hashfall/attack.py. Pure, so Node can test it.
export const CHARSETS = { l: "abcdefghijklmnopqrstuvwxyz", u: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", d: "0123456789", s: "!@#$%^&*()-_=+" };

export function* mangle(words) {
  const suffixes = ["", "!", ..."0123456789"];
  for (let y = 2015; y <= 2026; y++) suffixes.push(String(y));
  for (let raw of words) {
    const w = raw.replace(/\n$/, "");
    if (!w) continue;
    yield w;
    const seen = new Set([w]);
    for (const base of [w, w.charAt(0).toUpperCase() + w.slice(1), w.toUpperCase()]) {
      for (const suf of suffixes) {
        const v = base + suf;
        if (!seen.has(v)) { seen.add(v); yield v; }
      }
    }
  }
}

export function* bruteForce(charset, maxLen, minLen = 1) {
  const chars = [...charset];
  for (let len = minLen; len <= maxLen; len++) {
    const idx = new Array(len).fill(0);
    for (;;) {
      yield idx.map((i) => chars[i]).join("");
      let p = len - 1;
      while (p >= 0 && ++idx[p] === chars.length) { idx[p] = 0; p--; }
      if (p < 0) break;
    }
  }
}

export function expandMaskToken(set) { return CHARSETS[set]; }

export function* mask(pattern) {
  const slots = [];
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === "?" && i + 1 < pattern.length) {
      const set = CHARSETS[pattern[i + 1]];
      if (!set) throw new Error(`unknown mask token ?${pattern[i + 1]} (use ?l ?u ?d ?s)`);
      slots.push([...set]); i++;
    } else slots.push([pattern[i]]);
  }
  const idx = new Array(slots.length).fill(0);
  if (!slots.length) return;
  for (;;) {
    yield idx.map((v, k) => slots[k][v]).join("");
    let p = slots.length - 1;
    while (p >= 0 && ++idx[p] === slots[p].length) { idx[p] = 0; p--; }
    if (p < 0) break;
  }
}

export function keyspaceSize(charset, maxLen, minLen = 1) {
  const n = [...charset].length;
  let total = 0;
  for (let len = minLen; len <= maxLen; len++) total += n ** len;
  return total;
}

export function maskSize(pattern) {
  let total = 1;
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === "?" && i + 1 < pattern.length) { total *= (CHARSETS[pattern[i + 1]] || " ").length; i++; }
  }
  return total;
}

export function humanCount(n) {
  const units = ["", "K", "M", "B", "T"];
  let u = 0;
  while (Math.abs(n) >= 1000 && u < units.length - 1) { n /= 1000; u++; }
  return (u === 0 ? n.toFixed(0) : n.toFixed(1)) + units[u];
}

export function humanTime(seconds) {
  if (seconds < 1e-3) return `${(seconds * 1e6).toFixed(0)} microseconds`;
  if (seconds < 1) return `${(seconds * 1e3).toFixed(0)} ms`;
  for (const [unit, size] of [["years", 31557600], ["days", 86400], ["hours", 3600], ["minutes", 60]])
    if (seconds >= size) return `${(seconds / size).toFixed(1)} ${unit}`;
  return `${seconds.toFixed(2)} seconds`;
}
