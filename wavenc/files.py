"""Renaming files safely. Used by both the command line and the TUI."""
import os
from pathlib import Path

from .core import decrypt, encrypt

MAX_FILENAME = 255


class WavencError(Exception):
    """A problem to report to the user without a traceback."""


def _check_filename(name: str) -> None:
    """A token can hold any text, including '../x'. Never rename to that."""
    bad = set("/\\\0")
    if os.name == "nt":
        bad |= set('<>:"|?*') | {chr(c) for c in range(32)}
    if name in ("", ".", "..") or bad & set(name) or (os.name == "nt" and name[-1] in " ."):
        raise WavencError(f"{name!r} is not a valid file name")
    if len(name.encode("utf-8")) > MAX_FILENAME:
        raise WavencError(f"new name would exceed {MAX_FILENAME} bytes")


def hidden_name(name: str, key: str, hide_ext: bool) -> str:
    stem, ext = (name, "") if hide_ext else os.path.splitext(name)
    return encrypt(stem, key) + ext


def revealed_name(name: str, key: str) -> str:
    # Tokens never contain a dot, so a missing extension needs no flag:
    # the whole original name is inside the token.
    token, ext = os.path.splitext(name)
    return decrypt(token, key) + ext


def plan_renames(folder: Path, recursive: bool, new_name) -> list[tuple[Path, Path]]:
    """Work out every rename up front, so problems surface before anything changes."""
    if not folder.is_dir():
        raise WavencError(f"{folder} is not a directory")
    plan, taken = [], {}
    for src in sorted(p for p in folder.glob("**/*" if recursive else "*") if p.is_file()):
        try:
            name = new_name(src.name)
            _check_filename(name)
        except (ValueError, WavencError) as e:
            raise WavencError(f"{src}: {e}") from e
        dst = src.with_name(name)
        if os.path.lexists(dst):
            raise WavencError(f"collision: {src} → {dst}, which already exists")
        other = taken.setdefault(os.path.normcase(dst), src)
        if other != src:
            raise WavencError(f"collision: {other} and {src} would both become {dst}")
        plan.append((src, dst))
    return plan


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
