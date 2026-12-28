import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as wavenc from "../src/index.js";
import { extensionContext, samples, SHARED_SALT } from "../src/index.js";
import { FINGERPRINT_BYTES, fingerprintOf, importMaster, masterKey, permutation, phases, toText } from "../src/core.js";

const VECTORS = JSON.parse(readFileSync(new URL("../../tests/vectors.json", import.meta.url)));
const KEY = "chave123";
const encrypt = (name, key, options) => wavenc.encrypt(name, key, { salt: SHARED_SALT, ...options });
const decrypt = (token, key, options) => wavenc.decrypt(token, key, { salt: SHARED_SALT, ...options });
const NONE = new Uint8Array(0);
const SALT = Uint8Array.from({ length: 32 }, (_, i) => i);
const PDF = new TextEncoder().encode(".pdf");
const unhex = (text = "") => Uint8Array.from(Buffer.from(text, "hex"));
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

test("there are vectors to check, with and without context and salt", () => {
  assert.ok(VECTORS.length >= 20);
  for (const field of ["context_hex", "salt_hex", "extension"]) {
    assert.ok(VECTORS.some((v) => field in v) && VECTORS.some((v) => !(field in v)));
  }
});

for (const [i, v] of VECTORS.entries()) {
  test(`vector ${i}: ${v.name.slice(0, 30)}`, async () => {
    const data = new TextEncoder().encode(v.name);
    const options = { salt: v.salt_hex ? unhex(v.salt_hex) : SHARED_SALT };
    if (v.context_hex) options.context = unhex(v.context_hex);
    if ("extension" in v) assert.deepEqual(extensionContext(v.extension), options.context);
    const bytes = await masterKey(v.key, options.salt);
    assert.equal(hex(bytes), v.master_hex);
    const master = await importMaster(bytes);
    const fingerprint = await fingerprintOf(master, data, options.context);
    assert.equal(hex(fingerprint), v.fingerprint_hex);
    const angles = [
      ...(await phases(master, NONE, FINGERPRINT_BYTES / 2)),
      ...(await phases(master, fingerprint, data.length >> 1)),
    ];
    assert.deepEqual(angles, v.phases);
    assert.deepEqual(await permutation(master, fingerprint, data.length), v.order);
    assert.equal(await encrypt(v.name, v.key, options), v.token);
    assert.equal(await decrypt(v.token, v.key, options), v.name);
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

test("context and salt must both match", async () => {
  const token = await encrypt("report", KEY, { context: PDF, salt: SALT });
  assert.equal(await decrypt(token, KEY, { context: PDF, salt: SALT }), "report");
  for (const options of [undefined, { salt: SALT }, { context: PDF }, { context: PDF, salt: SALT.toReversed() }]) {
    await assert.rejects(decrypt(token, KEY, options), /cannot decode/);
  }
});

test("an empty context means the same as none", async () => {
  assert.equal(await encrypt("a", KEY, { context: NONE }), await encrypt("a", KEY));
});

test("the salt is required", async () => {
  const token = await encrypt("a", KEY);
  for (const call of [wavenc.encrypt, wavenc.decrypt]) {
    for (const options of [undefined, {}, { context: PDF }, { salt: undefined }, { salt: null }]) {
      await assert.rejects(call(token, KEY, options), { name: "TypeError", message: /SHARED_SALT/ });
    }
    // An empty salt must never quietly mean the shared one.
    for (const n of [0, 15]) await assert.rejects(call(token, KEY, { salt: new Uint8Array(n) }), /16 bytes.*SHARED_SALT/);
  }
});

test("the shared salt is the one from v0.4, and changing the exported array cannot change tokens", async () => {
  assert.equal(new TextDecoder().decode(SHARED_SALT), "wavenc v0.4");
  SHARED_SALT[0] ^= 1;
  try {
    await assert.rejects(encrypt("a", KEY), /16 bytes/);
  } finally {
    SHARED_SALT[0] ^= 1;
  }
});

test("bad contexts and salts are errors, also when decrypting", async () => {
  const token = await encrypt("a", KEY);
  for (const run of [(o) => encrypt("a", KEY, o), (o) => decrypt(token, KEY, o)]) {
    await assert.rejects(run({ context: new Uint8Array(256) }), /255 bytes/);
    await assert.rejects(run({ salt: new Uint8Array(15) }), /16 bytes/);
    await assert.rejects(run({ salt: "ab".repeat(32) }), /Uint8Array/);
    await assert.rejects(run({ context: ".pdf" }), /Uint8Array/);
  }
});

test("a salt changed after use is not mixed up with the old one", async () => {
  const salt = SALT.slice();
  const before = await encrypt("a", KEY, { salt });
  salt[0] ^= 1;
  assert.notEqual(await encrypt("a", KEY, { salt }), before);
});
