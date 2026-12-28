"""Standing-wave cipher for short texts. Experimental, NOT SECURE.

A string fixed at both ends vibrates as a sum of harmonics; harmonic n has the
shape sin(n*pi*x/length) and is zero at both ends. Bytes become harmonic
amplitudes, and the token is the string's shape sampled at L points:

    harmonics 1..8   a fingerprint of the plaintext, made with the key
    harmonics 9..L   the bytes of the plaintext, shifted and shuffled

Neighbouring harmonics are then mixed in pairs by secret phase angles, so the
wave alone does not show those bytes.

The shifts, the shuffle and the phases come from the key AND the fingerprint, so every
plaintext gets its own. Same plaintext + same key still gives the same token.

The key is first stretched with scrypt, which is slow on purpose, to make
guessing it expensive.
"""
import base64
import functools
import hashlib
import hmac
import math
import struct

FINGERPRINT_BYTES = 8
MIN_SALT_BYTES = 16
# The salt of v0.4, the same for everyone: only for tokens made without a private one.
# Too short to be a private salt, so the two can never be confused.
SHARED_SALT = b"wavenc v0.4"
MAX_PLAINTEXT_BYTES = 172  # 172 + 8 = 180 samples, the most that always fit 16 bits: see encrypt()
FILENAME_MAX_BYTES = 87  # 87 + 8 = 95 samples -> 254-char token, under the 255-byte filename limit


def _check_salt(salt: bytes | None) -> None:
    if salt is None:
        raise TypeError("salt is required: pass your own (16 or more random bytes), or SHARED_SALT for tokens made before 0.5.1")
    if not isinstance(salt, bytes):
        raise TypeError("salt must be bytes")
    if len(salt) < MIN_SALT_BYTES and salt != SHARED_SALT:
        raise ValueError(f"salt must be at least {MIN_SALT_BYTES} bytes, or SHARED_SALT for tokens made before 0.5.1")


@functools.lru_cache(maxsize=8)  # slow once per key and salt, not once per text
def master_key(key: str, salt: bytes) -> bytes:
    """Turn the typed key into 32 bytes. Costs about 0.15 s and 32 MB per key tried.

    A private salt makes guesses prepared in advance useless, and has to be
    known, in full, before any key can be tried.
    """
    _check_salt(salt)
    full_salt = salt if salt == SHARED_SALT else b"wavenc v0.5|" + salt
    return hashlib.scrypt(key.encode(), salt=full_salt, n=2**15, r=8, p=1, maxmem=2**26, dklen=32)


# Every keyed value is HMAC-SHA256(master, purpose + b"|" + data). Exact bytes, for
# ports to other languages (tests/vectors.json has the intermediate values):
#
#   fingerprint         b"name|"    + the plaintext in UTF-8            first 8 bytes
#     with a context    b"context|" + its length as 1 byte + context + the plaintext
#   keystream block k   b"stream|"  + fingerprint + k as 1 byte         blocks joined, first n bytes
#   shuffle rank i      b"shuffle|" + fingerprint + i as 2 bytes, big-endian
#   fingerprint phase i b"phase|"   + i as 2 bytes, big-endian          first 2 bytes, big-endian
#   body phase i        b"phase|"   + fingerprint + i as 2 bytes, b.e.  first 2 bytes, big-endian
#
# with k and i counting from 0, and n the length of the plaintext in bytes. Phase i
# turns the pair (2i, 2i+1) of its own part: there are 4 for the fingerprint
# (from the key alone, since it has to be read first) and n // 2 for the body.
def _hash(master: bytes, purpose: bytes, data: bytes) -> bytes:
    return hmac.digest(master, purpose + b"|" + data, hashlib.sha256)


def _check_context(context: bytes) -> None:
    if len(context) > 255:
        raise ValueError("context must be at most 255 bytes")


def _fingerprint(data: bytes, master: bytes, context: bytes = b"") -> bytes:
    if not context:
        return _hash(master, b"name", data)[:FINGERPRINT_BYTES]
    _check_context(context)
    return _hash(master, b"context", bytes([len(context)]) + context + data)[:FINGERPRINT_BYTES]


def _keystream(master: bytes, fingerprint: bytes, n: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < n:
        out += _hash(master, b"stream", fingerprint + bytes([counter]))
        counter += 1
    return out[:n]


def _permutation(master: bytes, fingerprint: bytes, n: int) -> list[int]:
    """Byte i of the plaintext goes to slot order[i], which is harmonic 8 + order[i] + 1.

    Each position is ranked by its own HMAC. Sorting the ranks as byte strings
    gives a keyed permutation that any language can reproduce exactly.
    """
    ranks = [_hash(master, b"shuffle", fingerprint + i.to_bytes(2, "big")) for i in range(n)]
    order = [0] * n
    for slot, i in enumerate(sorted(range(n), key=lambda i: ranks[i])):
        order[i] = slot
    return order


def _phases(master: bytes, fingerprint: bytes, count: int) -> list[int]:
    """Secret angles in steps of 1/65536 of a full turn: whole numbers, so ports can compare them exactly."""
    return [
        int.from_bytes(_hash(master, b"phase", fingerprint + i.to_bytes(2, "big"))[:2], "big")
        for i in range(count)
    ]


def _turn(amps: list, phases: list[int], direction: int) -> list[float]:
    """Rotate each pair of amplitudes (a, b) by its angle t; direction -1 undoes +1.

        (a, b)  ->  (a*cos t - b*sin t,  a*sin t + b*cos t)

    An odd amplitude left over at the end stays as it is.
    """
    out = list(amps)
    for i, phase in enumerate(phases):
        t = direction * 2 * math.pi * phase / 65536
        a, b = amps[2 * i], amps[2 * i + 1]
        out[2 * i] = a * math.cos(t) - b * math.sin(t)
        out[2 * i + 1] = a * math.sin(t) + b * math.cos(t)
    return out


def _synthesize(amps: list[int]) -> list[float]:
    """DST-I synthesis: harmonic amplitudes -> string shape.

        y_j = sum_{n=1..L} a_n * sin(n*pi*j / (L+1)),   j = 1..L

    The L points are evenly spaced strictly between the two fixed ends
    (j = 0 and j = L+1), where every harmonic is zero.
    """
    L = len(amps)
    return [
        sum(a * math.sin(n * math.pi * j / (L + 1)) for n, a in enumerate(amps, 1))
        for j in range(1, L + 1)
    ]


def _analyze(wave: list[float]) -> list[float]:
    """DST-I analysis: string shape -> harmonic amplitudes.

        a_n = 2/(L+1) * sum_{j=1..L} y_j * sin(n*pi*j / (L+1))

    On these points the harmonics are orthogonal: sum_j sin(n..)*sin(m..) is
    (L+1)/2 when n == m and 0 otherwise. So each sum isolates one amplitude,
    and 2/(L+1) normalizes it.
    """
    L = len(wave)
    return [
        2 / (L + 1) * sum(y * math.sin(n * math.pi * j / (L + 1)) for j, y in enumerate(wave, 1))
        for n in range(1, L + 1)
    ]


def extension_context(extension: str) -> bytes:
    """The context for a file whose extension stays readable, like ".jpg".

    Only A-Z are lowered, because lowering other letters varies between languages.
    So .JPG and .jpg give the same token.
    """
    return extension.encode("utf-8").lower()


def encrypt(plaintext: str, key: str, context: bytes = b"", salt: bytes | None = None) -> str:
    """Encrypt 1 to MAX_PLAINTEXT_BYTES bytes of text (counted in UTF-8).

    salt is required: private random bytes, or SHARED_SALT for old tokens.
    context is anything the reader will also know: what the text is for, or a
    file's visible extension.

    Neither is stored: decrypt() needs the same context and salt.
    """
    _check_salt(salt)
    data = plaintext.encode("utf-8")
    n = len(data)
    if not 0 < n <= MAX_PLAINTEXT_BYTES:
        raise ValueError(f"plaintext must be 1 to {MAX_PLAINTEXT_BYTES} bytes in UTF-8, got {n}")
    master = master_key(key, salt)
    fingerprint = _fingerprint(data, master, context)
    ks = _keystream(master, fingerprint, n)
    order = _permutation(master, fingerprint, n)
    body = [0] * n
    for i, byte in enumerate(data):
        body[order[i]] = (byte + ks[i]) % 256  # shift on the 256-step circle

    # Bytes centered on 0 become amplitudes, then each pair is turned by its phase.
    amps = _turn([b - 128 for b in fingerprint], _phases(master, b"", FINGERPRINT_BYTES // 2), 1)
    amps += _turn([b - 128 for b in body], _phases(master, fingerprint, n // 2), 1)

    # Why x2: storing round(2*y) puts each sample within 1/4 of its true value.
    # Decoding (analysis, then turning back) multiplies the samples by rows of
    # length sqrt(2/(L+1)): the analysis rows are orthogonal with that length, and
    # turning a pair of them keeps it. So by Cauchy-Schwarz each amplitude is off by at most
    #     1/4 * sum|row|  <=  1/4 * sqrt(L) * sqrt(2/(L+1))  <  sqrt(2)/4  ~  0.354
    # which is below 1/2, so round() recovers every byte exactly.
    # (With x1 the bound would be 0.71: no guarantee.) L is not limited here: the
    # factor sqrt(L/(L+1)) only gets closer to 1. At L = 180 the bound is 0.3526.
    # There is room to spare: any one sample may also be off by 1, adding at most
    # sqrt(2)/(L+1). The tightest case is L = 9: 0.335 + 0.141 = 0.477, still under 1/2.
    # So it does not matter that languages' sin and cos differ in the last digits and
    # may, about once in a billion texts, round a sample the other way.
    # Why at most 180 samples: that is the largest L where every round(2*y) fits int16.
    # Amplitudes are at most 128 before turning, and turning keeps sum(a^2) <= 128^2 * L
    # (one amplitude can grow to sqrt(2)*128, but only by taking from its partner).
    # A point is y = sum a_n * s_n with s_n = sin(n*pi*j/(L+1)) and sum(s^2) = (L+1)/2.
    # So by Cauchy-Schwarz
    #     |2*y|  <=  2 * 128*sqrt(L) * sqrt((L+1)/2)  =  128 * sqrt(2*L*(L+1))
    # which grows with L and is 32,673.9 at L = 180: under 32,767, so all L <= 180 fit.
    # L = 181 does not. Take the middle point, j = 91, where s = 1, 0, -1, 0, ..., 1.
    # Phases can turn all 90 pairs (-128, -128) to put their full length sqrt(2)*128
    # against it, and the last amplitude, left unturned, adds -128:
    #     2*y  =  -2 * (90 * sqrt(2)*128 + 128)  =  -32,839  <  -32,768.
    # Such phases are unlikely, but nothing rules them out for some key.
    q = [round(2 * y) for y in _synthesize(amps)]
    return _to_text(struct.pack(f">{len(q)}h", *q))


def _to_text(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def samples(token: str) -> list[float]:
    """The sampled wave: all the decoder ever sees."""
    raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    # Python skips characters that are not base64. Writing the bytes out again catches them.
    if len(raw) % 2 or _to_text(raw) != token:
        raise ValueError("not base64url text of whole 16-bit samples")
    return [q / 2 for q in struct.unpack(f">{len(raw) // 2}h", raw)]


def looks_like_token(text: str, max_bytes: int = FILENAME_MAX_BYTES) -> bool:
    """Whether some key could have made this text. Needs no key, so it cannot tell which.

    By default only tokens that fit in a file name count.

    Length and alphabet alone would accept names like "my-holiday-pictures-2019".
    But bytes only reach amplitude 128, or sqrt(2) * 128 ~ 181 after turning a pair,
    while random text decodes to harmonics in the thousands.
    """
    try:
        wave = samples(text)
    except ValueError:
        return False
    return 0 < len(wave) - FINGERPRINT_BYTES <= max_bytes and max(map(abs, _analyze(wave))) < 182


def decrypt(token: str, key: str, context: bytes = b"", salt: bytes | None = None) -> str:
    """Raises ValueError for a wrong key, context or salt, a damaged token, or text that is not a token."""
    # Mistakes in the call, not in the token: say so instead of "cannot decode".
    _check_salt(salt)
    _check_context(context)
    try:
        master = master_key(key, salt)
        data, fingerprint = _unscramble(samples(token), master)
        # A wrong key or a damaged token would need a matching fingerprint: a 1 in 2^64 chance.
        if hmac.compare_digest(_fingerprint(data, master, context), fingerprint):
            return data.decode("utf-8")
    except ValueError:
        pass
    raise ValueError(f"cannot decode {token!r}: wrong key or salt, or not a wavenc token")


def _unscramble(wave: list[float], master: bytes) -> tuple[bytes, bytes]:
    """Undo encrypt() without checking the result. Returns the plaintext's bytes and the stored fingerprint."""
    n = len(wave) - FINGERPRINT_BYTES
    if not 0 < n <= MAX_PLAINTEXT_BYTES:
        raise ValueError("wrong number of samples")
    amps = _analyze(wave)
    head, tail = amps[:FINGERPRINT_BYTES], amps[FINGERPRINT_BYTES:]
    head = _turn(head, _phases(master, b"", FINGERPRINT_BYTES // 2), -1)
    fingerprint = bytes(round(a) + 128 for a in head)  # ValueError if outside 0..255
    body = [round(a) + 128 for a in _turn(tail, _phases(master, fingerprint, n // 2), -1)]
    ks = _keystream(master, fingerprint, n)
    order = _permutation(master, fingerprint, n)
    return bytes((body[order[i]] - ks[i]) % 256 for i in range(n)), fingerprint
