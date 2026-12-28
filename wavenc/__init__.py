"""wavenc: standing-wave filename obfuscation. Experimental, NOT SECURE."""
from .core import SHARED_SALT, decrypt, encrypt, samples

__all__ = ["encrypt", "decrypt", "samples", "SHARED_SALT"]
