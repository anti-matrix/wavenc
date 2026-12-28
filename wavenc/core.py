"""Standing-wave cipher. Experimental, NOT SECURE.

A string fixed at both ends vibrates as a sum of harmonics; harmonic n has the
shape sin(n*pi*x/length) and is zero at both ends. Bytes become harmonic
amplitudes, and the token is the string's shape sampled at L points:

    harmonics 1..8   a fingerprint of the name, made with the key
    harmonics 9..L   the bytes of the name, shifted and shuffled

Neighbouring harmonics are then mixed in pairs by secret phase angles, so the
wave alone does not show those bytes.

The shifts, the shuffle and the phases come from the key AND the fingerprint, so every
name gets its own. Same name + same key still gives the same token.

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
MAX_BYTES = 87  # 87 + 8 = 95 samples -> 254-char token, under the 255-byte filename limit


@functools.lru_cache(maxsize=8)  # slow once per key, not once per name
def master_key(key: str) -> bytes:
    """Turn the typed key into 32 bytes. Costs about 0.15 s and 32 MB per key tried.

    The salt is the same for everyone because a token has no room for its own.
    So guesses prepared in advance work against every user: short or common
    keys stay weak. It also names the format, which keeps versions apart.
    """
    return hashlib.scrypt(key.encode(), salt=b"wavenc v0.4", n=2**15, r=8, p=1, maxmem=2**26, dklen=32)


# Every keyed value is HMAC-SHA256(master, purpose + b"|" + data). Exact bytes, for
# ports to other languages (tests/vectors.json has the intermediate values):
#
#   fingerprint         b"name|"    + the name in UTF-8                 first 8 bytes
#   keystream block k   b"stream|"  + fingerprint + k as 1 byte         blocks joined, first n bytes
#   shuffle rank i      b"shuffle|" + fingerprint + i as 2 bytes, big-endian
#   fingerprint phase i b"phase|"   + i as 2 bytes, big-endian          first 2 bytes, big-endian
#   name phase i        b"phase|"   + fingerprint + i as 2 bytes, b.e.  first 2 bytes, big-endian
#
# with k and i counting from 0, and n the length of the name in bytes. Phase i
# turns the pair (2i, 2i+1) of its own part: there are 4 for the fingerprint
# (from the key alone, since it has to be read first) and n // 2 for the name.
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
    """Byte i of the name goes to slot order[i], which is harmonic 8 + order[i] + 1.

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

    # Bytes centered on 0 become amplitudes, then each pair is turned by its phase.
    amps = _turn([b - 128 for b in fingerprint], _phases(master, b"", FINGERPRINT_BYTES // 2), 1)
    amps += _turn([b - 128 for b in body], _phases(master, fingerprint, n // 2), 1)

    # Why x2: storing round(2*y) puts each sample within 1/4 of its true value.
    # Decoding (analysis, then turning back) multiplies the samples by rows of
    # length sqrt(2/(L+1)): the analysis rows are orthogonal with that length, and
    # turning a pair of them keeps it. So by Cauchy-Schwarz each amplitude is off by at most
    #     1/4 * sum|row|  <=  1/4 * sqrt(L) * sqrt(2/(L+1))  <  sqrt(2)/4  ~  0.354
    # which is below 1/2, so round() recovers every byte exactly.
    # (With x1 the bound would be 0.71: no guarantee.)
    # There is room to spare: any one sample may also be off by 1, adding at most
    # sqrt(2)/(L+1). The tightest case is L = 9: 0.335 + 0.141 = 0.477, still under 1/2.
    # So it does not matter that languages' sin and cos differ in the last digits and
    # may, about once in a billion names, round a sample the other way.
    # It also fits int16. Turning keeps sum(a^2) <= 128^2 * L, so for L <= 95
    #     |2*y|  <=  2 * 128 * sqrt(L) * sqrt((L+1)/2)  <  17,300.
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


def decrypt(token: str, key: str) -> str:
    """Raises ValueError for a wrong key, a damaged token, or text that is not a token."""
    try:
        data, fingerprint = _unscramble(samples(token), master_key(key))
        # A wrong key or a damaged token would need a matching fingerprint: a 1 in 2^64 chance.
        if hmac.compare_digest(_fingerprint(data, master_key(key)), fingerprint):
            return data.decode("utf-8")
    except ValueError:
        pass
    raise ValueError(f"cannot decode {token!r}: wrong key, or not a wavenc token")


def _unscramble(wave: list[float], master: bytes) -> tuple[bytes, bytes]:
    """Undo encrypt() without checking the result. Returns the name's bytes and the stored fingerprint."""
    n = len(wave) - FINGERPRINT_BYTES
    if not 0 < n <= MAX_BYTES:
        raise ValueError("wrong number of samples")
    amps = _analyze(wave)
    head, tail = amps[:FINGERPRINT_BYTES], amps[FINGERPRINT_BYTES:]
    head = _turn(head, _phases(master, b"", FINGERPRINT_BYTES // 2), -1)
    fingerprint = bytes(round(a) + 128 for a in head)  # ValueError if outside 0..255
    body = [round(a) + 128 for a in _turn(tail, _phases(master, fingerprint, n // 2), -1)]
    ks = _keystream(master, fingerprint, n)
    order = _permutation(master, fingerprint, n)
    return bytes((body[order[i]] - ks[i]) % 256 for i in range(n)), fingerprint
