# wavenc

Hides filenames inside standing waves.

> **Experimental.** The design has not been independently reviewed. Have fun with it,
> but don't make it the only thing protecting something important.

```
relatório final.pdf  →  AKMAvQFT_4gB2_y9AAYDlAKPACYAYQCj_O_8PAFZ_fEAnv4k_N4CPQBzAs79WAE8_tsCeAEm_fI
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
4. **Make the wave.** The fingerprint sets harmonics 1 to 8 and the scrambled bytes set
   the rest, with amplitudes aₙ from −128 to 127:

   y(x) = Σ aₙ · sin(nπx / (L+1))

5. **Sample it** at L points, one per harmonic, and write the samples as base64url text.

**Decrypting** runs this backwards. A discrete sine transform splits the shape into its
harmonics and recovers every amplitude exactly. The fingerprint and the key then undo
the scrambling. Finally the result is encrypted again: if it doesn't give the very same
token, the key is wrong or the token was changed, and you get an error.

**Where the secrecy comes from:** steps 1 to 3. The wave is how the data is stored, not
what protects it: anyone can read the amplitudes, but without the key they are only
scrambled bytes.

## Limits

- The key matters most. Short or common keys can still be guessed.
- The token shows how long the name is, and the same name with the same key always gives the same token.
- Names can be up to 87 bytes, slightly less when the extension stays readable.
- Only names are hidden, never the contents of files.

## Use

Python 3.10+.

```
pip install "wavenc[tui] @ git+https://github.com/anti-matrix/wavenc"

wavenc                                  # terminal app
wavenc enc "relatório final.pdf" mykey
wavenc dec <token> mykey
wavenc hide <folder> mykey --dry-run    # preview; remove --dry-run to rename
wavenc reveal <folder> mykey
wavenc plot <token>                     # save the wave as wave.png
```
