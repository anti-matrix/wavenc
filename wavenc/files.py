"""Renaming files safely. Used by both the command line and the TUI."""
import os
import shutil
import subprocess
from pathlib import Path

from .core import FILENAME_MAX_BYTES, SHARED_SALT, decrypt, encrypt, extension_context, looks_like_token

MAX_FILENAME = 255


class WavencError(Exception):
    """A problem to report to the user without a traceback."""


class UnknownName(WavencError):
    """A name that is not a token at all, as opposed to one that does not decode."""


def _check_filename(name: str) -> None:
    """A token can hold any text, including '../x'. Never rename to that."""
    bad = set("/\\\0")
    if os.name == "nt":
        bad |= set('<>:"|?*') | {chr(c) for c in range(32)}
    if name in ("", ".", "..") or bad & set(name) or (os.name == "nt" and name[-1] in " ."):
        raise WavencError(f"{name!r} is not a valid file name")
    if len(name.encode("utf-8")) > MAX_FILENAME:
        raise WavencError(f"new name would exceed {MAX_FILENAME} bytes")


def hidden_name(name: str, key: str, hide_ext: bool, salt: bytes) -> str:
    # The visible extension is the context, so a.txt and a.pdf get unrelated tokens.
    stem, ext = (name, "") if hide_ext else os.path.splitext(name)
    size = len(stem.encode("utf-8"))
    if size > FILENAME_MAX_BYTES:  # the core could, but its token would be too long for a file name
        raise WavencError(f"name must be at most {FILENAME_MAX_BYTES} bytes in UTF-8, got {size}")
    return encrypt(stem, key, extension_context(ext), salt) + ext


def revealed_name(name: str, key: str, salt: bytes, max_bytes: int = FILENAME_MAX_BYTES) -> str:
    """Undo hidden_name(). With the core's max_bytes it reads any token, not only file names."""
    # Tokens never contain a dot, so a missing extension needs no flag:
    # the whole original name is inside the token.
    token, ext = os.path.splitext(name)
    if not looks_like_token(token, max_bytes):
        raise UnknownName(f"cannot decode {name!r}: not a wavenc token")
    try:
        return decrypt(token, key, extension_context(ext), salt) + ext
    except ValueError:
        if ext and _decodes(token, key, salt):
            raise WavencError(
                f"{name!r} was hidden without its extension: either by wavenc 0.4.1 or older "
                "(reveal it with that version), or the extension was added later"
            ) from None
        hint = ", or the extension was changed" if ext else ""
        if salt != SHARED_SALT:
            hint += ". Tokens made without a private salt need the shared one (--shared-salt)"
        raise WavencError(f"cannot decode {name!r}: wrong key or salt{hint}") from None


def _decodes(token: str, key: str, salt: bytes) -> bool:
    try:
        decrypt(token, key, b"", salt)
    except ValueError:
        return False
    return True


def plan_renames(
    folder: Path, recursive: bool, new_name, skip_unknown: bool = False, keep: tuple[Path, ...] = ()
) -> tuple[list[tuple[Path, Path]], list[Path]]:
    """Work out every rename up front, so problems surface before anything changes.

    Returns (old and new paths, files left alone). Always left alone: .env and the
    files in `keep`, because renaming the file that holds the salt or key would lose it.
    """
    if not folder.is_dir():
        raise WavencError(f"{folder} is not a directory")
    kept = {p.resolve() for p in keep}
    plan, left, taken = [], [], {}
    for src in sorted(p for p in folder.glob("**/*" if recursive else "*") if p.is_file()):
        if src.name.lower() == ".env" or src.resolve() in kept:
            left.append(src)
            continue
        try:
            name = new_name(src.name)
            _check_filename(name)
        except UnknownName as e:
            if skip_unknown:
                left.append(src)
                continue
            raise UnknownName(f"{src}: {e}") from e
        except (ValueError, WavencError) as e:
            raise WavencError(f"{src}: {e}") from e
        dst = src.with_name(name)
        if os.path.lexists(dst):
            raise WavencError(f"collision: {src} → {dst}, which already exists")
        other = taken.setdefault(os.path.normcase(dst), src)
        if other != src:
            raise WavencError(f"collision: {other} and {src} would both become {dst}")
        plan.append((src, dst))
    return plan, left


def unignored_env(folder: Path) -> list[Path]:
    """The .env files, from this folder up to the root of its git repository, that git would publish."""
    folder = folder.resolve()
    return [p / ".env" for p in (folder, *folder.parents) if (p / ".env").is_file() and git_would_publish(p / ".env")]


def git_would_publish(path: Path) -> bool:
    """Whether the file, which may not exist yet, is in a git repository that does not ignore it."""
    if not any((p / ".git").exists() for p in path.resolve().parents) or not shutil.which("git"):
        return False
    # Exit code 1 means "not ignored". This includes a file that was already committed.
    command = ["git", "-c", "core.fsmonitor=false", "check-ignore", "-q", path.name]
    return subprocess.run(command, cwd=path.parent, capture_output=True).returncode == 1


def rename_all(plan: list[tuple[Path, Path]]) -> None:
    """Apply the plan; if one rename fails, undo the ones already made."""
    done = []
    try:
        for src, dst in plan:
            if os.path.lexists(dst):  # os.rename overwrites silently on POSIX
                raise WavencError(f"collision: {dst} already exists")
            os.rename(src, dst)
            done.append((src, dst))
    except (OSError, WavencError) as e:
        stuck = []
        for src, dst in reversed(done):
            try:
                os.rename(dst, src)
            except OSError:
                stuck.append(f"\n  {dst} (was {src.name})")
        outcome = "could not restore:" + "".join(stuck) if stuck else "all files restored"
        raise WavencError(f"{e}; {outcome}") from e
