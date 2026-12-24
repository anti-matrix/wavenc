"""wavenc: standing-wave filename obfuscation. Experimental, NOT SECURE."""
from .core import decrypt, encrypt, samples

__all__ = ["encrypt", "decrypt", "samples"]
