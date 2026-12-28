import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { decrypt, encrypt, samples } from "../src/index.js";
import { FINGERPRINT_BYTES, fingerprintOf, importMaster, masterKey, permutation, phases, toText } from "../src/core.js";

const VECTORS = JSON.parse(readFileSync(new URL("../../tests/vectors.json", import.meta.url)));
const KEY = "chave123";
const NONE = new Uint8Array(0);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const rejects = (token, key) => assert.rejects(decrypt(token, key), /cannot decode/, token);

/** The same token with some of its stored 16-bit samples changed: [[index, amount], ...]. */
function nudged(token, changes) {
  const q = samples(token).map((y) => 2 * y);
  for (const [i, by] of changes) q[i] += by;
  const raw = new DataView(new ArrayBuffer(2 * q.length));
  q.forEach((v, i) => raw.setInt16(2 * i, v));
  return toText(new Uint8Array(raw.buffer));
}

test("there are vectors to check", () => assert.ok(VECTORS.length >= 20));

for (const [i, v] of VECTORS.entries()) {
  test(`vector ${i}: ${v.name.slice(0, 30)}`, async () => {
    const data = new TextEncoder().encode(v.name);
    const bytes = await masterKey(v.key);
    assert.equal(hex(bytes), v.master_hex);
    const master = await importMaster(bytes);
    const fingerprint = await fingerprintOf(master, data);
    assert.equal(hex(fingerprint), v.fingerprint_hex);
    const angles = [
      ...(await phases(master, NONE, FINGERPRINT_BYTES / 2)),
      ...(await phases(master, fingerprint, data.length >> 1)),
    ];
    assert.deepEqual(angles, v.phases);
    assert.deepEqual(await permutation(master, fingerprint, data.length), v.order);
    assert.equal(await encrypt(v.name, v.key), v.token);
    assert.equal(await decrypt(v.token, v.key), v.name);
  });
}

test("every length from 1 to 87 bytes makes the round trip", async () => {
  for (let n = 1; n <= 87; n++) {
    const token = await encrypt("x".repeat(n), KEY);
    assert.match(token, /^[A-Za-z0-9_-]{1,254}$/);
    assert.equal(await decrypt(token, KEY), "x".repeat(n));
  }
});

test("any one sample may be off by one", async () => {
  for (const name of ["a", "ab", "relatório final.pdf", "x".repeat(87)]) {
    const token = await encrypt(name, KEY);
    for (let i = 0; i < samples(token).length; i++) {
      for (const by of [1, -1]) assert.equal(await decrypt(nudged(token, [[i, by]]), KEY), name);
    }
  }
});

test("wrong keys, old tokens and text that is not a token are rejected", async () => {
  const token = await encrypt("ab", KEY);
  await rejects(token, "chave124");
  for (const text of ["", "abcd", "abcde", "README12", "não", "holiday photo", "AAAA".repeat(64), "A".repeat(400000),
    "AJj-7P7Y__v-7ACA_p8AGgK3", "_7j_ywAzATr_WAAzAPgDnQFd",
    token + "=", token + "!", " " + token, token + "\n", token.slice(1), token.slice(0, -1), token.slice(3)]) {
    await rejects(text, KEY);
  }
});

test("unused bits in the last character must be zero", async () => {
  const token = await encrypt("ab", KEY);
  const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  await rejects(token.slice(0, -1) + last[last.indexOf(token.at(-1)) + 1], KEY);
});

test("names must be 1 to 87 bytes of valid text", async () => {
  for (const name of ["", "x".repeat(88), "é".repeat(44)]) {
    await assert.rejects(encrypt(name, KEY), /1 to 87 bytes/);
  }
  // Half of an emoji: TextEncoder would silently replace it, and the name would come back different.
  await assert.rejects(encrypt("a\ud83c", KEY), /valid text/);
  await assert.rejects(encrypt("a", "\ud83c"), /valid text/);
});

test("an invisible mark at the start of a name is kept", async () => {
  const name = "\ufeffa.txt";
  assert.equal(await decrypt(await encrypt(name, KEY), KEY), name);
});

test("the slow key step runs once per key", async () => {
  await encrypt("a", "timed key");
  const start = performance.now();
  for (let i = 0; i < 10; i++) await encrypt("a", "timed key");
  assert.ok(performance.now() - start < 100 * 10 / 2, "10 cached encryptions took as long as 5 scrypt runs");
});
