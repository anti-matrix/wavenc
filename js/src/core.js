/**
 * Standing-wave cipher for short texts. Experimental.
 *
 * A port of wavenc/core.py, which explains the format and proves that decoding
 * is exact. Must reproduce tests/vectors.json.
 *
 * Runs in Node and in browsers. Browsers offer Web Crypto only on https and localhost.
 */
import { scryptAsync } from "@noble/hashes/scrypt.js";

export const FINGERPRINT_BYTES = 8;
/** With the fingerprint, 180 samples: the most that always fit 16 bits. core.py has the proof. */
export const MAX_PLAINTEXT_BYTES = 172;
export const MIN_SALT_BYTES = 16;
const NONE = new Uint8Array(0);
const SHARED = "wavenc v0.4";

/**
 * The salt of v0.4, the same for everyone: only for tokens made without a private one.
 * Too short to be a private salt, so the two can never be confused.
 */
export const SHARED_SALT = new TextEncoder().encode(SHARED);
const isShared = (salt) => String.fromCharCode(...salt.slice(0, 12)) === SHARED;

function utf8(text) {
  // TextEncoder replaces broken characters silently, so the original could not be recovered.
  if (/\p{Surrogate}/u.test(text)) throw new Error("not valid text: it contains half a character");
  return new TextEncoder().encode(text);
}

function join(...parts) {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

const range = (n) => Array.from({ length: n }, (_, i) => i);
const uint16 = (i) => Uint8Array.of(i >> 8, i & 255);

// --- Keyed values. The comment above _hash in core.py lists the exact bytes. ---

/** Turn the typed key into 32 bytes. Slow on purpose. */
export function masterKey(key, salt) {
  const fullSalt = isShared(salt) ? salt : join(utf8("wavenc v0.5|"), salt);
  return scryptAsync(utf8(key), fullSalt, { N: 2 ** 15, r: 8, p: 1, dkLen: 32 });
}

export function importMaster(bytes) {
  return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

const prepared = new Map(); // salt and key -> promise of their master, for the last 8

async function masterFor(key, salt) {
  const id = `${salt.join()}|${key}`;
  let master = prepared.get(id);
  if (!master) {
    master = masterKey(key, salt).then(importMaster);
    prepared.set(id, master);
    master.catch(() => prepared.delete(id));
    if (prepared.size > 8) prepared.delete(prepared.keys().next().value);
  }
  return master;
}

async function hash(master, purpose, ...data) {
  return new Uint8Array(await crypto.subtle.sign("HMAC", master, join(utf8(purpose + "|"), ...data)));
}

export async function fingerprintOf(master, data, context = NONE) {
  const full = context.length
    ? hash(master, "context", Uint8Array.of(context.length), context, data)
    : hash(master, "name", data);
  return (await full).slice(0, FINGERPRINT_BYTES);
}

async function keystream(master, fingerprint, n) {
  const blocks = range(Math.ceil(n / 32)).map((k) => hash(master, "stream", fingerprint, Uint8Array.of(k)));
  return join(...(await Promise.all(blocks))).slice(0, n);
}

/** Byte i of the plaintext goes to slot order[i]. */
export async function permutation(master, fingerprint, n) {
  const ranks = await Promise.all(range(n).map((i) => hash(master, "shuffle", fingerprint, uint16(i))));
  const order = new Array(n);
  range(n)
    .sort((a, b) => compareBytes(ranks[a], ranks[b]))
    .forEach((i, slot) => (order[i] = slot));
  return order;
}

function compareBytes(a, b) {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/** Secret angles in steps of 1/65536 of a full turn. */
export async function phases(master, fingerprint, count) {
  const hashes = await Promise.all(range(count).map((i) => hash(master, "phase", fingerprint, uint16(i))));
  return hashes.map((h) => h[0] * 256 + h[1]);
}

// --- The wave ---

/** Rotate each pair of amplitudes by its angle; direction -1 undoes +1. */
export function turn(amps, angles, direction) {
  const out = [...amps];
  angles.forEach((phase, i) => {
    const t = (direction * 2 * Math.PI * phase) / 65536;
    const a = amps[2 * i];
    const b = amps[2 * i + 1];
    out[2 * i] = a * Math.cos(t) - b * Math.sin(t);
    out[2 * i + 1] = a * Math.sin(t) + b * Math.cos(t);
  });
  return out;
}

/** out[j-1] = sum over n of values[n-1] * sin(n*pi*j / (L+1)): DST-I, its own inverse up to 2/(L+1). */
export function sineTransform(values) {
  const L = values.length;
  return range(L).map((j) =>
    values.reduce((sum, v, n) => sum + v * Math.sin(((n + 1) * Math.PI * (j + 1)) / (L + 1)), 0),
  );
}

// --- Text ---

export function toText(raw) {
  return btoa(String.fromCharCode(...raw)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** The sampled wave: all the decoder ever sees. Throws if the text is not a whole number of samples. */
export function samples(token) {
  const wave = readSamples(token);
  if (!wave) throw new Error("not base64url text of whole 16-bit samples");
  return wave;
}

function readSamples(token) {
  if (!/^[A-Za-z0-9_-]*$/.test(token) || token.length % 4 === 1) return null;
  const raw = Uint8Array.from(atob(token.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  // Writing the last bytes out again catches unused bits that are not zero.
  if (raw.length % 2 || toText(raw.slice(raw.length - (raw.length % 3))) !== lastGroup(token)) return null;
  const view = new DataView(raw.buffer);
  return range(raw.length / 2).map((i) => view.getInt16(2 * i) / 2);
}

const lastGroup = (token) => token.slice(token.length - (token.length % 4));

// --- Encrypt and decrypt ---

/**
 * The context for a file whose extension stays readable, like ".jpg".
 * Only A-Z are lowered, because lowering other letters varies between languages.
 */
export function extensionContext(extension) {
  return utf8(extension.replace(/[A-Z]/g, (letter) => letter.toLowerCase()));
}

function checked({ context = NONE, salt } = {}) {
  if (!(context instanceof Uint8Array)) throw new TypeError("context must be a Uint8Array");
  if (salt === undefined || salt === null) {
    throw new TypeError("salt is required: pass your own (16 or more random bytes), or SHARED_SALT for tokens made before 0.5.1");
  }
  if (!(salt instanceof Uint8Array)) throw new TypeError("salt must be a Uint8Array");
  if (context.length > 255) throw new Error("context must be at most 255 bytes");
  if (salt.length < MIN_SALT_BYTES && !isShared(salt)) {
    throw new Error(`salt must be at least ${MIN_SALT_BYTES} bytes, or SHARED_SALT for tokens made before 0.5.1`);
  }
  return { context, salt };
}

/**
 * Encrypt 1 to MAX_PLAINTEXT_BYTES bytes of text (counted in UTF-8).
 * options.salt: required. Private random bytes, at least 16, or SHARED_SALT for old tokens.
 * options.context: bytes the reader will also know: what the text is for, or a file's visible extension.
 * Neither is stored: decrypt() needs the same salt and context.
 */
export async function encrypt(plaintext, key, options) {
  const { context, salt } = checked(options);
  const data = utf8(plaintext);
  const n = data.length;
  if (n < 1 || n > MAX_PLAINTEXT_BYTES) {
    throw new Error(`plaintext must be 1 to ${MAX_PLAINTEXT_BYTES} bytes in UTF-8, got ${n}`);
  }
  const master = await masterFor(key, salt);
  const fingerprint = await fingerprintOf(master, data, context);
  const [shifts, order, headPhases, bodyPhases] = await Promise.all([
    keystream(master, fingerprint, n),
    permutation(master, fingerprint, n),
    phases(master, NONE, FINGERPRINT_BYTES / 2),
    phases(master, fingerprint, n >> 1),
  ]);
  const body = new Array(n);
  data.forEach((byte, i) => (body[order[i]] = (byte + shifts[i]) % 256));

  const center = (bytes) => Array.from(bytes, (b) => b - 128);
  const wave = sineTransform([...turn(center(fingerprint), headPhases, 1), ...turn(center(body), bodyPhases, 1)]);
  const raw = new DataView(new ArrayBuffer(2 * wave.length));
  wave.forEach((y, i) => raw.setInt16(2 * i, Math.round(2 * y)));
  return toText(new Uint8Array(raw.buffer));
}

/** Rejects for a wrong key, context or salt, a damaged token, or text that is not a token. */
export async function decrypt(token, key, options) {
  const { context, salt } = checked(options);
  const wave = readSamples(token);
  const plaintext = wave && (await unscramble(wave, await masterFor(key, salt), context));
  if (typeof plaintext !== "string") {
    throw new Error(`cannot decode ${JSON.stringify(token)}: wrong key or salt, or not a wavenc token`);
  }
  return plaintext;
}

/** The plaintext, or null if its fingerprint is not the one stored in the wave. */
async function unscramble(wave, master, context) {
  const n = wave.length - FINGERPRINT_BYTES;
  if (n < 1 || n > MAX_PLAINTEXT_BYTES) return null;
  const amps = sineTransform(wave).map((a) => (a * 2) / (wave.length + 1));
  const toBytes = (values) => values.map((a) => Math.round(a) + 128);

  const headPhases = await phases(master, NONE, FINGERPRINT_BYTES / 2);
  const head = toBytes(turn(amps.slice(0, FINGERPRINT_BYTES), headPhases, -1));
  if (head.some((b) => b < 0 || b > 255)) return null;
  const fingerprint = Uint8Array.from(head);

  const [shifts, order, bodyPhases] = await Promise.all([
    keystream(master, fingerprint, n),
    permutation(master, fingerprint, n),
    phases(master, fingerprint, n >> 1),
  ]);
  const body = toBytes(turn(amps.slice(FINGERPRINT_BYTES), bodyPhases, -1));
  // Uint8Array wraps around at 256 in both directions, like Python's % 256.
  const data = Uint8Array.from(order, (slot, i) => body[slot] - shifts[i]);

  const expected = await fingerprintOf(master, data, context);
  // Constant time: look at every byte before deciding.
  const difference = expected.reduce((sum, b, i) => sum | (b ^ fingerprint[i]), 0);
  if (difference !== 0) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data);
  } catch {
    return null;
  }
}
