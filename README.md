# wavenc

Encrypts short texts, like file names, IDs or codes, and stores them inside standing waves.

> **Experimental.** The design has not been independently reviewed. Have fun with it,
> but don't make it the only thing protecting something important.

```
relatório final.pdf  →  AEf-jQJb__f-Vf-y-84Az_7YBIwBQwCB_UgCCf7-_WwEivv2_FsAk_4e_OX_KAIR_yj85QAw_vE
```

## What it is

A deterministic, authenticated cipher for short texts, up to 172 bytes. It belongs to the same family as
AES-SIV: a keyed fingerprint of the plaintext both drives the encryption and proves, when
decrypting, that the key is right and the text is intact. You can add a **context**, such as
what the text is for: it isn't stored, and decrypting only works with the same one.

It is also a tool that uses this cipher to hide the names of the files in a folder.

## How it works

A string fixed at both ends, like a guitar string, vibrates as a sum of simple waves
called harmonics. wavenc stores each byte as the strength of one harmonic. The
token is the shape of the resulting string.

**Encrypting**

1. **Stretch the key.** scrypt turns your key into 32 bytes. It is slow on purpose
   (about 0.15 s), so guessing keys is expensive.
2. **Fingerprint the plaintext.** HMAC-SHA-256 of the plaintext, made with the stretched key and cut to 8 bytes.
   A context is fingerprinted too. For files it is the extension, when that stays readable, so `a.txt` and `a.pdf` get unrelated tokens.
3. **Scramble.** The key and the fingerprint together produce a stream of shifts and a
   shuffle. Each byte of the plaintext is shifted, then moved to another position. Every
   plaintext has its own fingerprint, so similar ones come out completely different.
4. **Mix in secret phases.** The fingerprint and the scrambled bytes become harmonic
   amplitudes from −128 to 127. Each pair of neighbours (a, b) is rotated by a secret angle t:

   (a·cos t − b·sin t, a·sin t + b·cos t)

5. **Make the wave.** The mixed amplitudes aₙ shape the string, with the fingerprint in
   harmonics 1 to 8 and the plaintext in the rest:

   y(x) = Σ aₙ · sin(nπx / (L+1))

6. **Sample it** at L points, one per harmonic, and write the samples as base64url text.

**Decrypting** runs this backwards. A discrete sine transform splits the shape into its
harmonics, the key turns the pairs back, and rounding recovers every byte exactly. The
fingerprint and the key then undo the scrambling. Finally the recovered plaintext is fingerprinted
again: if that doesn't match the stored fingerprint, the key is wrong or the token was
damaged, and you get an error, never a wrong text.

**Where the secrecy comes from:** steps 1 to 3. The secret phases make the wave itself depend
on the key: without it you see only mixed amplitudes, not the scrambled bytes. That is the
fun part of the experiment, not extra protection to rely on.

## Limits

- **Unaudited.** No independent expert has reviewed it. For anything important, use an established
  library instead, for example one with AES-SIV.
- **Short texts only:** 1 to 172 bytes in UTF-8, where accented letters take 2 and emoji 4. That is the
  most whose wave always fits the 16-bit samples. File names stop at 87 bytes, slightly less when the
  extension stays readable, because the token must fit in a file name.
- **Equal plaintexts give equal tokens** with the same key, salt and context, so anyone can see repeats.
  Few possible plaintexts, like yes or no, are easy to tell apart once one is known.
- **The length shows.** Tokens are about 2.7 times as long as the plaintext, plus 21 characters.
- **The fingerprint is 8 bytes,** half of AES-SIV's. A forged token passes with a chance of 1 in 2^64, and
  after billions of texts with one key, two may share a fingerprint and leak how they differ.
- A slightly altered token may still decode to the original plaintext (never to a different one), so don't treat tokens as unique IDs if they come from outside.
- The key matters most. Short or common keys can still be guessed.
- `hide` only hides file names, never the contents of files.

## Salt

The salt is random data mixed into the key before stretching. It makes guesses prepared in
advance useless, and as long as it stays private it is a second secret: your key can't even
be guessed without it.

You don't have to do anything: the first time you encrypt or hide something, or open the
terminal app, wavenc makes a salt for you and tells you where it is:

- **Windows:** `%APPDATA%\wavenc\salt`
- **Elsewhere:** `~/.config/wavenc/salt` (or under `$XDG_CONFIG_HOME`)

**Back it up.** It is a small text file. Keep a copy with your key, for example in a password
manager. Losing either one loses everything you encrypted. wavenc never overwrites or replaces this file.

**Moving to another computer:** copy the file to the same place there before using wavenc. If
wavenc already made a different salt there, replacing it is only safe if nothing was encrypted
with it. You can also use the copy without installing it, with `--salt-file PATH`.

**A separate salt for one project:** use "New salt" in the app's Salt tab, or run
`wavenc saltgen >> .env` in the project folder. wavenc uses the first salt it finds in:

1. `--salt-file PATH`
2. the `WAVENC_SALT` environment variable
3. a `.env` file in the folder you run it from
4. your own salt file

`hide` and `reveal` say which one they used. Never commit `.env`: wavenc warns you if git would.

**Older tokens:** before v0.5.1, tokens made without a salt used one that everybody shares. Add
`--shared-salt` to read them, or choose "Use shared salt" in the Salt tab. wavenc never uses
it otherwise.

## Use

Python 3.10+.

```
pip install "wavenc[tui] @ git+https://github.com/anti-matrix/wavenc"

wavenc                             # terminal app
wavenc keygen                      # print a strong random key
wavenc enc "any short text"        # up to 172 bytes
wavenc dec <token>
wavenc hide <folder> --dry-run     # preview the new file names; remove --dry-run to rename
wavenc reveal <folder>             # --skip-unknown if it also holds normal files
wavenc plot <token>                # save the wave as wave.png
```

The commands take the key from `--key-file PATH` (first line), then the `WAVENC_KEY`
environment variable, then a hidden prompt. A key typed as a last argument still works, but
it stays in your shell history. **If you lose the key, nothing encrypted with it can be recovered.**

**Upgrading to v0.5:** names hidden by v0.4.1 with a readable extension can't be revealed by
v0.5. Reveal those folders with v0.4.1 first, then upgrade and hide them again. Other v0.4
tokens still work with `--shared-salt`. Tokens from v0.3 or older never do.

If you change a hidden file's extension to a different one, like `.jpg` to `.png`, change it back
before revealing it. Upper and lower case don't matter.

## In your own code

Both languages need a salt: your own, or `SHARED_SALT` to read tokens made without one before
v0.5.1. Calling without a salt is an error.

**Python**

```python
import secrets
from wavenc import encrypt, decrypt

salt = secrets.token_bytes(32)  # make it once, keep it with the key

# An order number that visitors can't read or guess from the URL
token = encrypt("order 1042", key, context=b"order-url", salt=salt)
url = f"https://example.com/orders/{token}"

order = decrypt(token, key, context=b"order-url", salt=salt)  # "order 1042"
```

`decrypt` raises `ValueError` for a wrong key, salt or context, and for a changed or made-up token.
The context keeps uses apart: a token made for `b"order-url"` is refused where `b"game-code"` is
expected. `MAX_PLAINTEXT_BYTES` holds the length limit.

**JavaScript**

`js/` holds a port for browsers and Node 20.19+. It is not on npm yet: run `npm install` in `js/`,
then import it. Browsers need a bundler or an import map for `@noble/hashes`, and a page
served over https or from localhost.

```js
import { encrypt, decrypt } from "./js/src/index.js";

const salt = crypto.getRandomValues(new Uint8Array(32)); // make it once, keep it with the key
const context = new TextEncoder().encode("game-code");

const code = await encrypt("level 7, 3 lives", key, { salt, context });
const progress = await decrypt(code, key, { salt, context }); // throws if anything doesn't match
```

To use the salt from your salt file, turn its hex into bytes: `bytes.fromhex(text)` in Python,
`Uint8Array.from(text.trim().match(/../g), (h) => parseInt(h, 16))` in JavaScript.

For a file hidden with a readable extension, also pass the extension in lower case as the
context: `context=b".pdf"` in Python, `{ salt, context: extensionContext(".pdf") }` in JavaScript.

## Other languages

`tests/vectors.json` lists plaintexts (as `name`) and keys, some with a salt or a context (and the `extension`
it comes from), with the token each must produce, plus the
intermediate values, to show where a port goes wrong. Any implementation must reproduce
the file exactly. Entries without `salt_hex` use `SHARED_SALT`, the text `wavenc v0.4`.
