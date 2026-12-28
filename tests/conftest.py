import hashlib

import pytest

from wavenc import core, keys

USER_SALT = bytes(range(100, 132))  # what the tests' own salt file holds


@pytest.fixture(autouse=True)
def private_setup(monkeypatch, tmp_path_factory):
    """Keep the developer's own key, salts and .env out of the tests, and the tests out of them."""
    monkeypatch.delenv("WAVENC_KEY", raising=False)
    monkeypatch.delenv("WAVENC_SALT", raising=False)
    config = tmp_path_factory.mktemp("config")
    for variable in ("APPDATA", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(config))
    path = keys.user_salt_path()
    assert path.is_relative_to(config)
    path.parent.mkdir(parents=True)
    path.write_text(USER_SALT.hex() + "\n")
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))


@pytest.fixture
def first_run():
    """No salt anywhere yet. Returns where the salt file would go."""
    path = keys.user_salt_path()
    path.unlink()
    path.parent.rmdir()
    return path


@pytest.fixture
def fast_keys(monkeypatch):
    """For tests that try many keys: skip the deliberately slow key stretching.

    The rest of the cipher only sees 32 opaque bytes, so nothing else changes.
    """
    monkeypatch.setattr(core, "master_key", lambda key, salt: hashlib.sha256(salt + key.encode()).digest())
