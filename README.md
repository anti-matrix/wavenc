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

## Use

Python 3.10+.

```
pip install "wavenc[tui] @ git+https://github.com/anti-matrix/wavenc"

wavenc                             # terminal app
wavenc keygen                      # print a strong random key
wavenc enc "relatório final.pdf"
wavenc dec <token>
wavenc hide <folder> --dry-run     # preview; remove --dry-run to rename
wavenc reveal <folder>
wavenc plot <token>                # save the wave as wave.png
```

The commands take the key from `--key-file PATH` (first line), then the `WAVENC_KEY`
environment variable, then a hidden prompt. A key typed as a last argument still works, but
it stays in your shell history. **If you lose the key, the names cannot be recovered.**

**Upgrading:** v0.4 can't read tokens from v0.3 or older. Reveal your folders with the old
version first, then upgrade and hide them again.

## JavaScript

`js/` holds a port for browsers and Node 20.19+. It is not on npm yet: run `npm install` in `js/`,
then import it. Browsers need a bundler or an import map for `@noble/hashes`, and a page
served over https or from localhost.

```js
import { encrypt, decrypt } from "./js/src/index.js";

const token = await encrypt("relatório final.pdf", key);
const name = await decrypt(token, key); // throws for a wrong key
```

## Other languages

`tests/vectors.json` lists names and keys with the token each must produce, plus the
intermediate values, to show where a port goes wrong. Any implementation must reproduce
the file exactly.
