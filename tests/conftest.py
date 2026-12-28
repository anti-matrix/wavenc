import hashlib

import pytest

from wavenc import core


@pytest.fixture
def fast_keys(monkeypatch):
    """For tests that try many keys: skip the deliberately slow key stretching.

    The rest of the cipher only sees 32 opaque bytes, so nothing else changes.
    """
    monkeypatch.setattr(core, "master_key", lambda key: hashlib.sha256(key.encode()).digest())
