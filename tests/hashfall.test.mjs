import { test } from "node:test";
import assert from "node:assert/strict";
import { mangle, bruteForce, mask, keyspaceSize, maskSize, humanCount } from "../docs/hashfall.js";

const take = (gen) => [...gen];

test("mangle yields word, case and suffix variants, combined", () => {
  const all = new Set(take(mangle(["dragon"])));
  for (const w of ["dragon", "Dragon", "DRAGON", "dragon1", "Dragon2024", "dragon!"]) assert.ok(all.has(w), w);
  assert.ok(!all.has("dragon") === false);
});

test("mangle skips blanks and trailing newlines", () => {
  assert.deepEqual(take(mangle(["cat\n", "", "  "])).slice(0, 1), ["cat"]);
});

test("brute force order and completeness", () => {
  assert.deepEqual(take(bruteForce("ab", 2)), ["a", "b", "aa", "ab", "ba", "bb"]);
  assert.equal(take(bruteForce("abc", 3)).length, keyspaceSize("abc", 3));
});

test("mask expands tokens and literals", () => {
  const out = take(mask("?u?d"));
  assert.equal(out.length, 26 * 10);
  assert.ok(out.includes("A0") && out.includes("Z9"));
  assert.deepEqual(take(mask("x?d")).slice(0, 3), ["x0", "x1", "x2"]);
  assert.throws(() => take(mask("?z")));
});

test("size helpers", () => {
  assert.equal(keyspaceSize("ab", 3), 2 + 4 + 8);
  assert.equal(maskSize("?u?l?l?d?d"), 26 * 26 * 26 * 10 * 10);
  assert.equal(humanCount(1500000), "1.5M");
  assert.equal(humanCount(42), "42");
});

test("mask matches a known password shape", () => {
  const out = new Set(take(mask("?u?l?l?d?d")));
  assert.ok(out.has("Cat42"));
});
