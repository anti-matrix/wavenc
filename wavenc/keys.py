"""Where the command line gets its key and salt, without leaving them in the shell history."""
import codecs
import getpass
import os
import secrets
import sys
from pathlib import Path
from typing import NamedTuple

from .core import MIN_SALT_BYTES, SHARED_SALT
from .files import WavencError

SALT_NAME = "WAVENC_SALT"
SALT_BYTES = 32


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


class Salt(NamedTuple):
    value: bytes
    source: str  # in full, for the command line
    label: str  # in short, for the TUI
    created: bool = False


def user_salt_path(platform: str = sys.platform) -> Path:
    if platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", ""))
        if not base.is_absolute():
            base = Path.home() / ".config"
    return base / "wavenc" / "salt"


def read_salt(salt_file: Path | None, shared: bool = False, create: bool = False) -> Salt:
    """First match wins: --salt-file, WAVENC_SALT, .env in this folder, the user salt file.

    With create, a missing user salt file is made on the spot. A salt that is
    found but unusable is always an error: going on with another one would hide
    names in a way the user does not expect.
    """
    if shared and salt_file is not None:
        raise WavencError("use --shared-salt or --salt-file, not both")
    if shared:
        return Salt(SHARED_SALT, "shared (legacy)", "shared (legacy)")
    if salt_file is not None:
        return _salt(_file_salt(salt_file), str(salt_file), "from --salt-file")
    if text := os.environ.get(SALT_NAME):
        return _salt(text, f"{SALT_NAME} in the environment", f"from {SALT_NAME}")
    env = Path(".env").resolve()
    if env.is_file() and (text := _salt_line(_loose_text(env), str(env))) is not None:
        return _salt(text, str(env), "from .env")

    path = user_salt_path()
    created = False
    if not os.path.lexists(path):
        if not create:
            raise WavencError(
                f"no salt found: not in --salt-file, {SALT_NAME}, .env in this folder or {path}. "
                "Tokens made without a private salt (before 0.5.1) need --shared-salt"
            )
        create_salt_file(path)
        created = True
    path = path.resolve()  # Python from the Microsoft Store keeps it somewhere else
    return _salt(_file_salt(path), str(path), "your salt file", created)


def created_message(salt: Salt) -> str:
    if not salt.created:
        return ""
    return f"Created your salt at {salt.source}. Back it up with your key: losing either loses your names."


def create_salt_file(path: Path) -> None:
    """Never overwrites: raises FileExistsError if the file is already there."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write_private(path, secrets.token_hex(SALT_BYTES) + "\n", os.O_EXCL)


def append_env_salt(env: Path, salt: bytes) -> None:
    """Add a WAVENC_SALT line to a .env that has none, keeping everything else in it."""
    check_env_has_no_salt(env)
    raw = env.read_bytes() if env.is_file() else b""
    start = "\n" if raw and not raw.endswith(b"\n") else ""
    _write_private(env, f"{start}{SALT_NAME}={salt.hex()}\n", os.O_APPEND)


def check_env_has_no_salt(env: Path) -> None:
    if not env.is_file():
        return
    if _salt_line(_loose_text(env), str(env)) is not None:
        raise WavencError(f"{env} already has a salt; replacing it would lose the names hidden with it")
    if env.read_bytes().startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        raise WavencError(f"{env} is saved as UTF-16; save it as UTF-8 first")


def _write_private(path: Path, text: str, flag: int) -> None:
    """Write to a file that only the user can read (if new), and make sure it reached the disk."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | flag, 0o600), "a", encoding="ascii", newline="\n") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def _salt(text: str, source: str, label: str, created: bool = False) -> Salt:
    try:
        return Salt(parse_salt(text), source, label, created)
    except WavencError as e:
        raise WavencError(f"{source}: {e}") from None


def parse_salt(text: str) -> bytes:
    try:
        salt = bytes.fromhex(text.strip())
    except ValueError:
        raise WavencError("the salt is not valid hex (two digits 0-9 or a-f per byte)") from None
    if not salt:
        raise WavencError("the salt is empty")
    if len(salt) < MIN_SALT_BYTES:
        raise WavencError(f"the salt is too short: it needs at least {MIN_SALT_BYTES} bytes ({2 * MIN_SALT_BYTES} hex digits)")
    return salt


def _file_salt(path: Path) -> str:
    """The salt in a file that holds either just the hex or a WAVENC_SALT= line."""
    text = _loose_text(path)
    line = _salt_line(text, str(path))
    return text if line is None else line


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
