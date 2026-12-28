"""Where the command line gets its key and salt, without leaving them in the shell history."""
import codecs
import getpass
import os
import sys
from pathlib import Path

from .core import MIN_SALT_BYTES
from .files import WavencError

SALT_NAME = "WAVENC_SALT"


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


# --- Salt. Error messages say where it came from, never what it is. ---


def read_salt(salt_file: Path | None) -> tuple[bytes, str]:
    """Returns the salt and where it came from: --salt-file, the environment, or .env in this folder."""
    if salt_file is not None:
        text = _loose_text(salt_file)
        value = _salt_line(text, str(salt_file))
        if value is None:
            value = text.strip()
        source = str(salt_file)
    elif value := os.environ.get(SALT_NAME):
        source = f"{SALT_NAME} in the environment"
    elif Path(".env").is_file() and (value := _salt_line(_loose_text(Path(".env")), ".env")) is not None:
        source = str(Path(".env").resolve())
    else:
        return b"", "default (shared)"
    if not value:
        raise WavencError(f"{source}: the salt is empty")
    try:
        return parse_salt(value), source
    except WavencError as e:
        raise WavencError(f"{source}: {e}") from None


def parse_salt(text: str) -> bytes:
    """Hex to bytes. Empty text means the default salt."""
    try:
        salt = bytes.fromhex(text.strip())
    except ValueError:
        raise WavencError("the salt is not valid hex (two digits 0-9 or a-f per byte)") from None
    if salt and len(salt) < MIN_SALT_BYTES:
        raise WavencError(f"the salt is too short: it needs at least {MIN_SALT_BYTES} bytes ({2 * MIN_SALT_BYTES} hex digits)")
    return salt


def _loose_text(path: Path) -> str:
    """Read a file whose encoding may even change halfway.

    PowerShell's >> can append UTF-16 to a UTF-8 file. The salt line is plain
    ASCII, so dropping the zero bytes and byte order marks makes it readable.
    """
    raw = path.read_bytes()
    for junk in (codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, b"\0"):
        raw = raw.replace(junk, b"")
    return raw.decode("utf-8", errors="replace")


def _salt_line(text: str, source: str) -> str | None:
    """The value of WAVENC_SALT=... or None. Doubtful cases are errors: a wrong guess would hide names with the wrong salt."""
    values = set()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#"):
            continue
        name, equals, value = line.partition("=")
        if equals and name.removeprefix("export ").strip() == SALT_NAME:
            values.add(value.strip().strip("\"'").strip().lower())
        elif SALT_NAME in line:
            raise WavencError(f"{source}: {SALT_NAME}=... must be on its own line")
    if len(values) > 1:
        raise WavencError(f"{source}: it has different {SALT_NAME} lines; keep the one your files were hidden with")
    return values.pop() if values else None
