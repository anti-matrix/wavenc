"""wavenc: a cipher for short texts that stores them in standing waves. Experimental, NOT SECURE."""
from .core import MAX_PLAINTEXT_BYTES, SHARED_SALT, decrypt, encrypt, samples

__all__ = ["encrypt", "decrypt", "samples", "MAX_PLAINTEXT_BYTES", "SHARED_SALT"]
