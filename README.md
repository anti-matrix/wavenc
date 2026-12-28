# wavenc

Hides filenames inside standing waves.

> **Experimental.** The design has not been independently reviewed. Have fun with it,
> but don't make it the only thing protecting something important.

```
relatório final.pdf  →  AEf-jQJb__f-Vf-y-84Az_7YBIwBQwCB_UgCCf7-_WwEivv2_FsAk_4e_OX_KAIR_yj85QAw_vE
```

## How it works

A string fixed at both ends, like a guitar string, vibrates as a sum of simple waves
called harmonics. wavenc stores each byte as the strength of one harmonic. The
encrypted name is the shape of the resulting string.

**Encrypting**

1. **Stretch the key.** scrypt turns your key into 32 bytes. It is slow on purpose
   (about 0.15 s), so guessing keys is expensive.
2. **Fingerprint the name.** HMAC-SHA-256 of the name, made with the stretched key and cut to 8 bytes.
   When the extension stays readable it is fingerprinted too, so `a.txt` and `a.pdf` get unrelated tokens.
3. **Scramble.** The key and the fingerprint together produce a stream of shifts and a
   shuffle. Each byte of the name is shifted, then moved to another position. Every
   name has its own fingerprint, so similar names come out completely different.
4. **Mix in secret phases.** The fingerprint and the scrambled bytes become harmonic
   amplitudes from −128 to 127. Each pair of neighbours (a, b) is rotated by a secret angle t:

   (a·cos t − b·sin t, a·sin t + b·cos t)

5. **Make the wave.** The mixed amplitudes aₙ shape the string, with the fingerprint in
   harmonics 1 to 8 and the name in the rest:

   y(x) = Σ aₙ · sin(nπx / (L+1))

6. **Sample it** at L points, one per harmonic, and write the samples as base64url text.

**Decrypting** runs this backwards. A discrete sine transform splits the shape into its
harmonics, the key turns the pairs back, and rounding recovers every byte exactly. The
fingerprint and the key then undo the scrambling. Finally the recovered name is fingerprinted
again: if that doesn't match the stored fingerprint, the key is wrong or the token was
damaged, and you get an error, never a wrong name.

**Where the secrecy comes from:** steps 1 to 3. The secret phases make the wave itself depend
on the key: without it you see only mixed amplitudes, not the scrambled bytes. That is the
fun part of the experiment, not extra protection to rely on.

## Limits

- The key matters most. Short or common keys can still be guessed.
- The token shows how long the name is, and the same name with the same key always gives the same token.
- A slightly altered token may still decode to the original name (never to a different one), so don't treat tokens as unique IDs if they come from outside.
- Names can be up to 87 bytes, slightly less when the extension stays readable.
- Only names are hidden, never the contents of files.

## Salt

The salt is random data mixed into the key before stretching. Without one of your own, you
share the default with every other user, so guesses prepared in advance work against all of
you. With one, those guesses are useless, and if you keep it private it is a second secret:
your key can't even be guessed without it.

```
wavenc saltgen >> .env             # adds a WAVENC_SALT=... line
```

wavenc looks for a salt in `--salt-file PATH`, then the `WAVENC_SALT` environment variable,
then a `.env` file in the folder you run it from. `hide` and `reveal` say which one they used.

- **Back up the salt together with the key.** Losing either one loses the names.
- Never commit `.env`. `hide` warns you if git would.
- Names hidden without a salt can't be revealed with one. Reveal them before you add it.

## Use

Python 3.10+.

```
pip install "wavenc[tui] @ git+https://github.com/anti-matrix/wavenc"

wavenc                             # terminal app
wavenc keygen                      # print a strong random key
wavenc enc "relatório final.pdf"
wavenc dec <token>
wavenc hide <folder> --dry-run     # preview; remove --dry-run to rename
wavenc reveal <folder>             # --skip-unknown if it also holds normal files
wavenc plot <token>                # save the wave as wave.png
```

The commands take the key from `--key-file PATH` (first line), then the `WAVENC_KEY`
environment variable, then a hidden prompt. A key typed as a last argument still works, but
it stays in your shell history. **If you lose the key, the names cannot be recovered.**

**Upgrading to v0.5:** names hidden by v0.4.1 with a readable extension can't be revealed by
v0.5. Reveal those folders with v0.4.1 first, then upgrade and hide them again. Other v0.4
tokens still work, as long as you don't set a salt. Tokens from v0.3 or older never do.

If you change a hidden file's extension to a different one, like `.jpg` to `.png`, change it back
before revealing it. Upper and lower case don't matter.

## JavaScript

`js/` holds a port for browsers and Node 20.19+. It is not on npm yet: run `npm install` in `js/`,
then import it. Browsers need a bundler or an import map for `@noble/hashes`, and a page
served over https or from localhost.

```js
import { encrypt, decrypt } from "./js/src/index.js";

const token = await encrypt("relatório final.pdf", key);
const name = await decrypt(token, key); // throws for a wrong key
```

Both take a third argument `{ context, salt }`, two optional `Uint8Array`s. For a file hidden
with a readable extension, use `extensionContext(".pdf")` as the context.

## Other languages

`tests/vectors.json` lists names and keys, some with a salt or a context (and the `extension`
it comes from), with the token each must produce, plus the
intermediate values, to show where a port goes wrong. Any implementation must reproduce
the file exactly.
