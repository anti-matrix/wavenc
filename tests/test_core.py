import hashlib
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

from wavenc.core import _analyze, _fingerprint, _permutation, decrypt, encrypt, master_key, samples

ROOT = Path(__file__).parent.parent
KEY = "chave123"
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


def test_different_keys_give_different_tokens():
    assert encrypt("report.pdf", "chave123") != encrypt("report.pdf", "chave124")


@pytest.mark.parametrize("size", range(1, 88))
def test_token_is_filename_safe_and_fits(size):
    token = encrypt("x" * size, KEY)
    assert re.fullmatch(r"[A-Za-z0-9_-]+", token)
    assert len(token) <= 254


@pytest.mark.parametrize("name", ["", "x" * 88, "é" * 44])
def test_bad_length_is_rejected(name):
    with pytest.raises(ValueError):
        encrypt(name, KEY)


@pytest.mark.parametrize("name, token", [
    ("a", "_7j_ywAzATr_WAAzAPgDnQFd"),
    ("relatório final.pdf", "AKMAvQFT_4gB2_y9AAYDlAKPACYAYQCj_O_8PAFZ_fEAnv4k_N4CPQBzAs79WAE8_tsCeAEm_fI"),
])
def test_v03_format_is_frozen(name, token):
    """If this fails, existing hidden files can no longer be revealed: that needs a new version."""
    assert encrypt(name, "chave123") == token


def test_same_token_in_a_fresh_process():
    code = "from wavenc.core import encrypt; print(encrypt('report.pdf', 'chave123'))"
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
    master = master_key(KEY)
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


def test_any_changed_character_is_rejected():
    token = encrypt("report.pdf", KEY)
    for i, old in enumerate(token):
        for new in "Aa0-_":
            if new != old:
                assert_rejected(token[:i] + new + token[i + 1:], KEY)
    for changed in (token + "=", token + "A", token + "!", token[:-1], token[1:], " " + token):
        assert_rejected(changed, KEY)


@pytest.mark.parametrize("token", ["abcd", "abcde"])
def test_samples_of_malformed_text_is_a_value_error(token):
    with pytest.raises(ValueError):
        samples(token)


def test_guessing_a_key_is_slow():
    """Each guess costs one scrypt run: about 0.15 s and 32 MB, instead of a microsecond."""
    expected = hashlib.scrypt(b"chave123", salt=b"wavenc v0.3", n=2**15, r=8, p=1, maxmem=2**26, dklen=32)
    assert master_key("chave123") == expected


def test_the_slow_step_runs_once_per_key(monkeypatch):
    runs, real = [], hashlib.scrypt
    monkeypatch.setattr(hashlib, "scrypt", lambda *a, **k: runs.append(1) or real(*a, **k))
    for n in range(20):
        name = f"IMG_{n}"
        assert decrypt(encrypt(name, "a key no other test uses"), "a key no other test uses") == name
    assert len(runs) == 1


def test_v02_tokens_are_rejected_not_misread():
    assert_rejected("AJj-7P7Y__v-7ACA_p8AGgK3", "chave123")


@pytest.mark.parametrize("key", ["", "clé 🔑", "k" * 1000])
def test_any_text_works_as_a_key(key):
    assert decrypt(encrypt("relatório.pdf", key), key) == "relatório.pdf"
