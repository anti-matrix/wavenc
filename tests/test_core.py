import ast
import base64
import hashlib
import json
import math
import os
import random
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest

import wavenc
from wavenc import MAX_PLAINTEXT_BYTES, SHARED_SALT, core
from wavenc.core import FILENAME_MAX_BYTES, _analyze, _synthesize, _fingerprint, _permutation, _phases, _turn, extension_context, looks_like_token, master_key, samples

ROOT = Path(__file__).parent.parent
KEY = "chave123"


def encrypt(name, key, context=b"", salt=SHARED_SALT):
    return core.encrypt(name, key, context, salt)


def decrypt(token, key, context=b"", salt=SHARED_SALT):
    return core.decrypt(token, key, context, salt)

NAMES = [
    "report.pdf",
    "relatório final.pdf",
    "ação de guarda.docx",
    "notes — draft.txt",
    "日本語のファイル.txt",
    "party 🎉🌊.png",
    "a",
    "x" * 87,
]


def random_name(rng: random.Random, size: int) -> str:
    """Random valid text of exactly `size` UTF-8 bytes, mixing 1- to 4-byte characters."""
    out = ""
    while size:
        ch = rng.choice(["a", "Z", "7", " ", ".", "é", "ã", "—", "語", "🌊", chr(rng.randrange(1, 128))])
        if len(ch.encode()) <= size:
            out += ch
            size -= len(ch.encode())
    return out


@pytest.mark.parametrize("name", NAMES)
def test_round_trip(name):
    assert decrypt(encrypt(name, KEY), KEY) == name


@pytest.mark.parametrize("batch", range(4))  # 4 x 750 = 3,000; batches can run in parallel
def test_random_round_trips(batch, fast_keys):
    rng = random.Random(f"2026-{batch}")
    for _ in range(750):
        name = random_name(rng, rng.randint(1, 87))
        key = random_name(rng, rng.randint(1, 30))
        assert decrypt(encrypt(name, key), key) == name, (name, key)


@pytest.mark.parametrize("batch", range(4))
def test_random_round_trips_of_long_texts(batch, fast_keys):
    rng = random.Random(f"long-{batch}")
    for size in range(FILENAME_MAX_BYTES + 1 + batch, MAX_PLAINTEXT_BYTES + 1, 4):  # the batches cover every length
        text, key = random_name(rng, size), random_name(rng, rng.randint(1, 30))
        assert decrypt(encrypt(text, key), key) == text, (text, key)


def test_the_two_limits():
    """172 comes from the 16-bit samples, 87 from file names. A 480-character token is no file name."""
    assert (MAX_PLAINTEXT_BYTES, FILENAME_MAX_BYTES) == (172, 87)
    assert len(encrypt("x" * FILENAME_MAX_BYTES, KEY)) == 254
    assert len(encrypt("x" * MAX_PLAINTEXT_BYTES, KEY)) == 480


def test_different_keys_give_different_tokens():
    assert encrypt("report.pdf", "chave123") != encrypt("report.pdf", "chave124")


@pytest.mark.parametrize("size", range(1, 88))
def test_token_is_filename_safe_and_fits(size):
    token = encrypt("x" * size, KEY)
    assert re.fullmatch(r"[A-Za-z0-9_-]+", token)
    assert len(token) <= 254


@pytest.mark.parametrize("name", ["", "x" * 173, "é" * 87])
def test_bad_length_is_rejected(name):
    with pytest.raises(ValueError, match="1 to 172 bytes"):
        encrypt(name, KEY)


VECTORS = json.loads((ROOT / "tests" / "vectors.json").read_text("utf-8"))


def test_vectors_file_is_not_empty():
    assert len(VECTORS) >= 20
    for field in ("context_hex", "salt_hex", "extension"):
        assert any(field in v for v in VECTORS) and any(field not in v for v in VECTORS)


@pytest.mark.parametrize("v", VECTORS, ids=range(len(VECTORS)))
def test_vectors(v):
    """The format is frozen. If this fails, hidden files can no longer be revealed: that needs a new version."""
    data, context, salt = v["name"].encode(), bytes.fromhex(v.get("context_hex", "")), bytes.fromhex(v["salt_hex"]) if "salt_hex" in v else SHARED_SALT
    if "extension" in v:
        assert extension_context(v["extension"]) == context
    master = master_key(v["key"], salt)
    assert master.hex() == v["master_hex"]
    fingerprint = _fingerprint(data, master, context)
    assert fingerprint.hex() == v["fingerprint_hex"]
    assert _permutation(master, fingerprint, len(data)) == v["order"]
    assert _phases(master, b"", 4) + _phases(master, fingerprint, len(data) // 2) == v["phases"]
    assert encrypt(v["name"], v["key"], context, salt) == v["token"]
    assert decrypt(v["token"], v["key"], context, salt) == v["name"]


def test_core_does_not_use_pythons_random_module():
    """Its shuffle cannot be reproduced in other languages."""
    tree = ast.parse((ROOT / "wavenc" / "core.py").read_text("utf-8"))
    imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert "random" not in {a.name for n in imports for a in n.names} | {getattr(n, "module", None) for n in imports}


@pytest.mark.parametrize("size", [1, 2, 87, 172])
def test_permutation_uses_every_slot_once(size):
    assert sorted(_permutation(b"m" * 32, b"f" * 8, size)) == list(range(size))


def test_same_token_in_a_fresh_process():
    code = "from wavenc import *; print(encrypt('report.pdf', 'chave123', salt=SHARED_SALT))"
    env = {**os.environ, "PYTHONHASHSEED": "7"}
    run = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True)
    assert run.stdout.strip() == encrypt("report.pdf", KEY)


def test_samples_are_half_steps():
    wave = samples(encrypt("report.pdf", KEY))
    assert len(wave) == 8 + len("report.pdf")  # 8 for the fingerprint
    assert all((2 * y).is_integer() for y in wave)
    assert any(wave)


def amplitudes(token):
    """What anyone can read from a token without the key."""
    return [round(a) for a in _analyze(samples(token))]


def test_similar_names_share_no_more_amplitudes_than_chance():
    """In v0.1, IMG_2041 and IMG_2042 shared 7 of 8 amplitudes."""
    waves = [amplitudes(encrypt(f"IMG_{n}", KEY)) for n in range(2000, 2500)]
    pairs = [(a, b) for one, two in zip(waves, waves[1:]) for a, b in zip(one, two)]
    shared = sum(a == b for a, b in pairs) / len(pairs)
    assert shared < 0.01  # chance is 1/256, about 0.004


def test_subtracting_two_tokens_does_not_cancel_the_key():
    """In v0.1 the differences were those of the plain names, shuffled."""
    one, two = "aaaaaaaaaa", "bbbbbbbbbb"
    differences = {(b - a) % 256 for a, b in zip(amplitudes(encrypt(one, KEY)), amplitudes(encrypt(two, KEY)))}
    assert differences != {1}
    assert len(differences) > 5


def test_shuffle_depends_on_the_name_not_only_its_length():
    """In v0.1 it depended only on key and length."""
    master = master_key(KEY, SHARED_SALT)
    orders = {tuple(_permutation(master, _fingerprint(f"IMG_{n}".encode(), master), 8)) for n in range(100)}
    assert len(orders) > 90


def assert_rejected(token, key):
    with pytest.raises(ValueError, match="cannot decode"):
        decrypt(token, key)


@pytest.mark.parametrize("token", ["", encrypt("a", KEY)[:22], "abcd", "abcde", "README12", "não", "holiday photo"])
def test_text_that_is_not_a_token_is_rejected(token):
    assert_rejected(token, KEY)


def test_wrong_key_is_rejected(fast_keys):
    """One-letter names are the hard case: most garbage bytes are valid text."""
    for name in ("a", "relatório final.pdf"):
        token = encrypt(name, KEY)
        for n in range(300):
            assert_rejected(token, f"wrong{n}")


def nudged(token, changes):
    """The same token with some of its stored 16-bit samples changed: {index: amount}."""
    q = [round(2 * y) for y in samples(token)]
    for i, by in changes.items():
        q[i] += by
    return base64.urlsafe_b64encode(struct.pack(f">{len(q)}h", *q)).decode().rstrip("=")


@pytest.mark.parametrize("name", ["a", "ab", "relatório final.pdf", "x" * 87, "x" * 172])
def test_any_one_sample_may_be_off_by_one(name):
    """Languages' sin and cos differ slightly, so another program may round a sample the other way."""
    token = encrypt(name, KEY)
    for i in range(len(samples(token))):
        for by in (1, -1):
            other = nudged(token, {i: by})
            assert other != token
            assert decrypt(other, KEY) == name


def test_a_long_token_survives_every_sample_being_off_by_one():
    name, rng = "x" * 87, random.Random(5)
    token = encrypt(name, KEY)
    for _ in range(50):
        assert decrypt(nudged(token, {i: rng.choice((1, -1)) for i in range(95)}), KEY) == name


def test_a_changed_token_gives_the_right_name_or_an_error_never_another_name():
    token = encrypt("report.pdf", KEY)
    rejected = 0
    for i, old in enumerate(token):
        for new in "Aa0-_":
            try:
                assert decrypt(token[:i] + new + token[i + 1:], KEY) == "report.pdf"
            except ValueError:
                rejected += 1
    assert rejected > len(token)  # most changes are far more than a rounding difference


def test_text_must_be_exactly_a_token():
    """Python's base64 skips characters it does not know, which would accept these."""
    token = encrypt("ab", KEY)  # 10 samples, 20 bytes: the last character has 2 unused bits
    assert len(token) % 4 == 3
    last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    unused_bit_set = token[:-1] + last[last.index(token[-1]) + 1]
    for text in (token + "=", token + "!", " " + token, token + "\n", token[:5] + " " + token[5:], unused_bit_set,
                 token[:-1], token[1:], token[:-3], token[3:], token + "A"):
        assert_rejected(text, KEY)


def test_text_too_long_to_be_a_token_is_rejected():
    assert_rejected("A" * 483, KEY)  # 181 samples
    assert_rejected("A" * 400_000, KEY)  # at once, without analyzing the wave


@pytest.mark.parametrize("token", ["abcd", "abcde"])
def test_samples_of_malformed_text_is_a_value_error(token):
    with pytest.raises(ValueError):
        samples(token)


def test_guessing_a_key_is_slow():
    """Each guess costs one scrypt run: about 0.15 s and 32 MB, instead of a microsecond."""
    expected = hashlib.scrypt(b"chave123", salt=b"wavenc v0.4", n=2**15, r=8, p=1, maxmem=2**26, dklen=32)
    assert master_key("chave123", SHARED_SALT) == expected


def test_the_slow_step_runs_once_per_key(monkeypatch):
    runs, real = [], hashlib.scrypt
    monkeypatch.setattr(hashlib, "scrypt", lambda *a, **k: runs.append(1) or real(*a, **k))
    for n in range(20):
        name = f"IMG_{n}"
        assert decrypt(encrypt(name, "a key no other test uses"), "a key no other test uses") == name
    assert len(runs) == 1


MAX_SAMPLES = MAX_PLAINTEXT_BYTES + core.FINGERPRINT_BYTES


def worst_wave(L, j):
    """Amplitudes and phases that push point j as far down as bytes and phases can.

    A pair is longest at (-128, -128). Its phase then points it straight against
    (sin(n*pi*j/(L+1)), sin((n+1)*pi*j/(L+1))), so nothing of its length is wasted.
    """
    s = [math.sin(n * math.pi * j / (L + 1)) for n in range(1, L + 1)]
    against = [math.atan2(-s[i + 1], -s[i]) - math.atan2(-128, -128) for i in range(0, L - 1, 2)]
    amps = [-128] * L
    if L % 2 and s[-1] < 0:
        amps[-1] = 127
    return amps, [round(angle / (2 * math.pi) * 65536) % 65536 for angle in against]


@pytest.mark.parametrize("L", [9, 10, 94, 95, 96, MAX_SAMPLES - 1, MAX_SAMPLES])
def test_worst_waves_fit_16_bits_and_decode_exactly(L):
    highest = 0
    for j in range(1, L + 1):
        amps, phases = worst_wave(L, j)
        for turned_by in (phases, [(p + 32768) % 65536 for p in phases]):  # half a turn: the same, upwards
            stored = [round(2 * y) for y in _synthesize(_turn(amps, turned_by, 1))]
            struct.pack(f">{L}h", *stored)  # raises if one does not fit
            highest = max(highest, *map(abs, stored))
            exact = _turn(_analyze([q / 2 for q in stored]), turned_by, -1)
            assert max(abs(x - a) for x, a in zip(exact, amps)) <= math.sqrt(2) / 4
    if L == MAX_SAMPLES:
        assert highest == 32674  # the worst case is really reached here, close to 32767


def test_the_maximum_is_the_largest_possible():
    """With one sample more, some wave would not fit in 16 bits."""
    L = MAX_SAMPLES + 1
    amps, phases = worst_wave(L, (L + 1) // 2)
    assert min(round(2 * y) for y in _synthesize(_turn(amps, phases, 1))) < -(2**15)


def test_largest_possible_waves_survive_rounding_to_16_bits():
    """Every amplitude at its limit, signs chosen to pile up at each point of the string in turn."""
    L, rng = 95, random.Random(1)
    for j in range(1, L + 1):
        phases = [rng.randrange(65536) for _ in range(L // 2)]
        pull = _turn([math.sin(n * math.pi * j / (L + 1)) for n in range(1, L + 1)], phases, -1)
        amps = [-128 if s < 0 else 127 for s in pull]
        for a in (amps, [-1 - x for x in amps]):
            stored = [round(2 * y) for y in _synthesize(_turn(a, phases, 1))]
            assert max(map(abs, stored)) < 2**15
            assert [round(x) for x in _turn(_analyze([q / 2 for q in stored]), phases, -1)] == a


@pytest.mark.parametrize("size", [1, 2, 7, 8])
def test_turning_back_undoes_turning_and_keeps_the_energy(size):
    amps, phases = [100, -128, 3, 127, 0, -1, 55, 9][:size], [1, 16384, 40000, 65535][: size // 2]
    turned = _turn(amps, phases, 1)
    assert _turn(turned, phases, -1) == pytest.approx(amps)
    assert sum(a * a for a in turned) == pytest.approx(sum(a * a for a in amps))
    if size >= 4:
        assert turned[2:4] == pytest.approx([-127, 3])  # 16384 is a quarter turn


def test_the_wave_does_not_show_the_scrambled_bytes_without_the_key():
    """The fingerprint is stored in harmonics 1 to 8, but only the right phases bring it back."""
    master = master_key(KEY, SHARED_SALT)
    for n in range(50):
        name = f"IMG_{n}"
        fingerprint = _fingerprint(name.encode(), master)
        seen = _analyze(samples(encrypt(name, KEY)))[:8]
        assert [round(a) + 128 for a in seen] != list(fingerprint)
        assert bytes(round(a) + 128 for a in _turn(seen, _phases(master, b"", 4), -1)) == fingerprint


@pytest.mark.parametrize("token", ["AJj-7P7Y__v-7ACA_p8AGgK3", "_7j_ywAzATr_WAAzAPgDnQFd"])
def test_v02_and_v03_tokens_are_rejected_not_misread(token):
    assert_rejected(token, "chave123")


@pytest.mark.parametrize("key", ["", "clé 🔑", "k" * 1000])
def test_any_text_works_as_a_key(key):
    assert decrypt(encrypt("relatório.pdf", key), key) == "relatório.pdf"


SALT = bytes(range(32))


def test_context_and_salt_must_both_match():
    token = encrypt("report", KEY, b".pdf", SALT)
    assert decrypt(token, KEY, b".pdf", SALT) == "report"
    for context, salt in [(b"", SALT), (b".txt", SALT), (b".pdf", SHARED_SALT), (b".pdf", SALT[::-1])]:
        with pytest.raises(ValueError, match="cannot decode"):
            decrypt(token, KEY, context, salt)


def test_context_cannot_be_confused_with_the_name_or_another_context():
    master = master_key(KEY, SHARED_SALT)
    inputs = [(b"abc", b""), (b"bc", b"a"), (b"c", b"ab"), (b"\x01abc", b""), (b"\x02abc", b""), (b"abc", b"\x01")]
    assert len({_fingerprint(name, master, context) for name, context in inputs}) == len(inputs)


def test_same_name_in_different_contexts_gives_unrelated_tokens():
    one, two = (samples(encrypt("report", KEY, c)) for c in (b".txt", b".pdf"))
    assert sum(a == b for a, b in zip(one, two)) <= 1


def test_limit_of_context():
    assert decrypt(encrypt("a", KEY, b"c" * 255), KEY, b"c" * 255) == "a"
    for call in (encrypt, decrypt):
        with pytest.raises(ValueError, match="255 bytes"):
            call(encrypt("a", KEY), KEY, b"c" * 256)


@pytest.mark.parametrize("function", [core.encrypt, core.decrypt])
def test_salt_is_required(function):
    token = encrypt("a", KEY)
    for call in (lambda: function(token, KEY), lambda: function(token, KEY, b".pdf"), lambda: function(token, KEY, salt=None)):
        with pytest.raises(TypeError, match="SHARED_SALT"):
            call()
    with pytest.raises(TypeError, match="bytes"):
        function(token, KEY, salt="ab" * 32)
    for short in (b"", b"s" * 15):  # an empty salt must never quietly mean the shared one
        with pytest.raises(ValueError, match="16 bytes.*SHARED_SALT"):
            function(token, KEY, salt=short)


def test_shared_salt_is_the_one_from_v04_and_cannot_be_a_private_one():
    assert wavenc.SHARED_SALT == b"wavenc v0.4"
    assert len(SHARED_SALT) < core.MIN_SALT_BYTES


def test_salt_goes_into_scrypt_under_its_own_label():
    options = dict(n=2**15, r=8, p=1, maxmem=2**26, dklen=32)
    assert master_key(KEY, SALT) == hashlib.scrypt(KEY.encode(), salt=b"wavenc v0.5|" + SALT, **options)


def test_a_token_too_long_for_a_file_name_only_counts_with_the_core_limit():
    token = encrypt("x" * (FILENAME_MAX_BYTES + 1), KEY)
    assert not looks_like_token(token)
    assert looks_like_token(token, MAX_PLAINTEXT_BYTES)


def test_every_token_looks_like_one(fast_keys):
    for size in range(1, 88):
        for key in ("k1", "k2", "k3"):
            assert looks_like_token(encrypt("x" * size, key))


@pytest.mark.parametrize("text", ["", "README", "holiday photo", "my-holiday-pictures-2019", "a" * 24, "IMG_20260101_123456_HDR_",
                                  "report_final_version_2_reviewed", "A" * 400, "não"])
def test_ordinary_names_do_not_look_like_tokens(text):
    """Some have a possible length and alphabet: only the size of the harmonics gives them away."""
    assert not looks_like_token(text)
