"""Standing-wave cipher. Experimental, NOT SECURE.

A string fixed at both ends vibrates as a sum of harmonics; harmonic n has the
shape sin(n*pi*x/length) and is zero at both ends. Bytes become harmonic
amplitudes, and the token is the string's shape sampled at L points:

    harmonics 1..8   a fingerprint of the name, made with the key
    harmonics 9..L   the bytes of the name, shifted and shuffled

The shifts and the shuffle come from the key AND the fingerprint, so every
name gets its own. Same name + same key still gives the same token.

The key is first stretched with scrypt, which is slow on purpose, to make
guessing it expensive.
"""
import base64
import functools
import hashlib
import hmac
import math
import random
import struct

FINGERPRINT_BYTES = 8
MAX_BYTES = 87  # 87 + 8 = 95 samples -> 254-char token, under the 255-byte filename limit


@functools.lru_cache(maxsize=8)  # slow once per key, not once per name
def master_key(key: str) -> bytes:
    """Turn the typed key into 32 bytes. Costs about 0.15 s and 32 MB per key tried.

    The salt is the same for everyone because a token has no room for its own.
    So guesses prepared in advance work against every user: short or common
    keys stay weak. It also names the format, which keeps versions apart.
    """
    return hashlib.scrypt(key.encode(), salt=b"wavenc v0.3", n=2**15, r=8, p=1, maxmem=2**26, dklen=32)


def _hash(master: bytes, purpose: bytes, data: bytes) -> bytes:
    return hmac.digest(master, purpose + b"|" + data, hashlib.sha256)


def _fingerprint(data: bytes, master: bytes) -> bytes:
    return _hash(master, b"name", data)[:FINGERPRINT_BYTES]


def _keystream(master: bytes, fingerprint: bytes, n: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < n:
        out += _hash(master, b"stream", fingerprint + bytes([counter]))
        counter += 1
    return out[:n]


def _permutation(master: bytes, fingerprint: bytes, n: int) -> list[int]:
    """Byte i of the name goes to slot order[i], which is harmonic 8 + order[i] + 1."""
    order = list(range(n))
    random.Random(_hash(master, b"shuffle", fingerprint)).shuffle(order)
    return order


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


def encrypt(name: str, key: str) -> str:
    data = name.encode("utf-8")
    n = len(data)
    if not 0 < n <= MAX_BYTES:
        raise ValueError(f"name must be 1 to {MAX_BYTES} bytes in UTF-8, got {n}")
    master = master_key(key)
    fingerprint = _fingerprint(data, master)
    ks = _keystream(master, fingerprint, n)
    order = _permutation(master, fingerprint, n)
    body = [0] * n
    for i, byte in enumerate(data):
        body[order[i]] = (byte + ks[i]) % 256  # shift on the 256-step circle
    amps = [b - 128 for b in [*fingerprint, *body]]  # center on 0

    # Why x2: storing round(2*y) puts each sample within 1/4 of its true value.
    # Analysis turns that into an amplitude error of at most
    #     2/(L+1) * 1/4 * sum_j |sin(n*pi*j/(L+1))|  <  2 * 1/4 * 2/pi  ~  0.32
    # which is below 1/2, so round() recovers every integer amplitude exactly.
    # (With x1 the bound would be 0.64: no guarantee.)
    # It also fits int16: |2*y| < 2 * 128 * 96 * 2/pi ~ 15,700.
    q = [round(2 * y) for y in _synthesize(amps)]
    return base64.urlsafe_b64encode(struct.pack(f">{len(q)}h", *q)).decode().rstrip("=")


def samples(token: str) -> list[float]:
    """The sampled wave: all the decoder ever sees."""
    raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    if len(raw) % 2:
        raise ValueError("not a whole number of 16-bit samples")
    return [q / 2 for q in struct.unpack(f">{len(raw) // 2}h", raw)]


def _unscramble(token: str, key: str) -> str:
    """Undo encrypt() without checking the result: a wrong key gives garbage or an error."""
    stored = [round(a) + 128 for a in _analyze(samples(token))]
    fingerprint, body = bytes(stored[:FINGERPRINT_BYTES]), stored[FINGERPRINT_BYTES:]
    n = len(body)
    master = master_key(key)
    ks = _keystream(master, fingerprint, n)
    order = _permutation(master, fingerprint, n)
    return bytes((body[order[i]] - ks[i]) % 256 for i in range(n)).decode("utf-8")


def decrypt(token: str, key: str) -> str:
    """Raises ValueError for a wrong key, a changed token, or text that is not a token."""
    try:
        name = _unscramble(token, key)
        # encrypt() is deterministic, so the right name and key rebuild this exact
        # token. Garbage would need a matching fingerprint: a 1 in 2^64 chance.
        if encrypt(name, key) == token:
            return name
    except ValueError:
        pass
    raise ValueError(f"cannot decode {token!r}: wrong key, or not a wavenc token")
