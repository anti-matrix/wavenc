"""Where the command line gets its key, without leaving it in the shell history."""
import codecs
import getpass
import os
import sys
from pathlib import Path

from .files import WavencError


def read_key(argument: str | None, key_file: Path | None, confirm: bool = False) -> str:
    """First match wins: the old key argument, --key-file, WAVENC_KEY, a hidden prompt.

    confirm: ask twice at the prompt, because hiding files with a mistyped key
    would make their names unrecoverable.
    """
    if argument is not None and key_file is not None:
        raise WavencError("give the key as an argument or with --key-file, not both")
    if argument is not None:
        print("wavenc: warning: a key in the command is visible in your shell history; "
              "use --key-file, WAVENC_KEY or the prompt", file=sys.stderr)
        key = argument
    elif key_file is not None:
        key = _first_line(key_file)
    else:
        key = os.environ.get("WAVENC_KEY") or _ask(confirm)
    if not key:
        raise WavencError("the key is empty")
    return key


def _first_line(path: Path) -> str:
    raw = path.read_bytes()
    # PowerShell's > may save UTF-16, or UTF-8 with an invisible mark in front.
    utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    try:
        text = raw.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeDecodeError:
        raise WavencError(f"{path} is not a text file") from None
    return text.split("\n", 1)[0].removesuffix("\r")


def _ask(confirm: bool) -> str:
    try:
        key = getpass.getpass("Key: ")
        if confirm and key and getpass.getpass("Same key again: ") != key:
            raise WavencError("the two keys do not match; nothing was renamed")
    except (EOFError, KeyboardInterrupt):
        raise WavencError("no key given") from None
    return key
