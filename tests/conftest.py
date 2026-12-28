import hashlib

import pytest

from wavenc import core


@pytest.fixture(autouse=True)
def no_ambient_secrets(monkeypatch, tmp_path_factory):
    """Keep the developer's own key, salt and .env out of the tests."""
    monkeypatch.delenv("WAVENC_KEY", raising=False)
    monkeypatch.delenv("WAVENC_SALT", raising=False)
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))


@pytest.fixture
def fast_keys(monkeypatch):
    """For tests that try many keys: skip the deliberately slow key stretching.

    The rest of the cipher only sees 32 opaque bytes, so nothing else changes.
    """
    monkeypatch.setattr(core, "master_key", lambda key, salt=b"": hashlib.sha256(salt + key.encode()).digest())
