"""Command line for wavenc. Experimental, NOT SECURE."""
import argparse
import secrets
import sys
from pathlib import Path

from . import plot
from .core import MAX_PLAINTEXT_BYTES, encrypt
from .files import UnknownName, WavencError, hidden_name, plan_renames, rename_all, revealed_name, unignored_env
from .keys import SALT_BYTES, SALT_NAME, Salt, created_message, read_key, read_salt, user_salt_path


def _rename_command(args, new_name) -> None:
    keep = tuple(p for p in (args.key_file, args.salt_file, user_salt_path()) if p)
    skip_unknown = args.command == "reveal" and args.skip_unknown
    try:
        plan, left = plan_renames(args.dir, args.recursive, new_name, skip_unknown, keep)
    except UnknownName as e:
        raise WavencError(f"{e} (--skip-unknown leaves such files alone)") from None
    if not args.dry_run:
        rename_all(plan)
    for src, dst in plan:
        print(f"{src.relative_to(args.dir)} → {dst.name}")
    print(f"{len(plan)} file(s) {'would be ' if args.dry_run else ''}renamed")
    if left:
        print(f"{len(left)} file(s) left alone:")
        for path in left:
            print(f"  {path.relative_to(args.dir)}")


def _run_tui() -> None:
    try:
        from .tui import WavencApp
    except ImportError as e:
        raise WavencError(f"the TUI needs textual: pip install textual ({e})") from None
    salt = _announced(read_salt(None, create=True))
    WavencApp(salt, notice=created_message(salt)).run()


def _announced(salt: Salt) -> Salt:
    if salt.created:
        print(created_message(salt), file=sys.stderr)
    return salt


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wavenc", description="Encrypts short texts and file names inside standing waves. Experimental, NOT SECURE.")
    commands = parser.add_subparsers(dest="command", required=True)

    enc = commands.add_parser("enc", help="encrypt a short text")
    enc.add_argument("plaintext", help=f"plaintext to encrypt, up to {MAX_PLAINTEXT_BYTES} bytes")
    dec = commands.add_parser("dec", help="decrypt a token")
    dec.add_argument("token", help="a token, or a hidden file name with its extension")
    draw = commands.add_parser("plot", help="draw a token's wave as a PNG")
    draw.add_argument("token")
    draw.add_argument("output", nargs="?", type=Path, default=Path("wave.png"), help="default: wave.png")

    commands.add_parser("keygen", help="print a new random key")
    commands.add_parser("saltgen", help="print a new random salt, as a line for .env")
    commands.add_parser("tui", help="open the terminal app (also the default with no arguments)")

    hide = commands.add_parser("hide", help="encrypt every file name in a directory", description="Encrypt every file name in a directory.")
    hide.add_argument("--hide-ext", action="store_true", help="encrypt the extension too")
    reveal = commands.add_parser("reveal", help="undo hide", description="Decrypt the file names that hide made.")
    reveal.add_argument("--skip-unknown", action="store_true", help="leave files alone whose names are not tokens")
    for sub in (hide, reveal):
        sub.add_argument("dir", type=Path)
        sub.add_argument("--recursive", action="store_true", help="include files in subdirectories")
        sub.add_argument("--dry-run", action="store_true", help="print old → new without renaming")
    for sub in (enc, dec, hide, reveal):
        sub.add_argument("key", nargs="?", help="visible in shell history: better leave it out and be asked")
        sub.add_argument("--key-file", type=Path, metavar="PATH", help="read the key from the first line of a file")
        sub.add_argument("--salt-file", type=Path, metavar="PATH", help="read the salt from a file")
        sub.add_argument("--shared-salt", action="store_true", help="use the old salt that everyone shares, for older tokens")
    return parser


def _options_first(argv: list[str]) -> list[str]:
    """Reorder to: command, options, "--", everything else.

    Tokens, plaintexts and keys may start with "-", and only "--" makes argparse
    accept them. For hide and reveal, anything with a dash stays an option, so
    a typo like --dry-rum is an error and not a key.
    """
    command, *rest = argv
    if command not in ("enc", "dec", "plot", "hide", "reveal"):
        return argv
    options, plain = [], []
    while rest:
        arg = rest.pop(0)
        if arg == "--":
            plain += rest
            break
        if arg in ("-h", "--help") or arg.startswith(("--key", "--salt", "--shared") if command in ("enc", "dec", "plot") else "-"):
            options.append(arg)
            if arg in ("--key-file", "--salt-file") and rest:
                options.append(rest.pop(0))
        else:
            plain.append(arg)
    return [command, *options, "--", *plain]


def main(argv: list[str] | None = None) -> int:
    # Piped output on Windows defaults to a legacy code page that lacks "→", Japanese, emoji...
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    argv = sys.argv[1:] if argv is None else argv
    args = _parser().parse_args(_options_first(argv or ["tui"]))
    try:
        if "key" in args:
            # Only commands that make new tokens may create a salt: for old tokens it would be the wrong one.
            found = _announced(read_salt(args.salt_file, args.shared_salt, create=args.command in ("enc", "hide")))
            salt = found.value
            args.key = read_key(args.key, args.key_file, confirm=args.command == "hide")
        if args.command == "enc":
            print(encrypt(args.plaintext, args.key, salt=salt))
        elif args.command == "dec":
            print(revealed_name(args.token, args.key, salt, MAX_PLAINTEXT_BYTES))
        elif args.command == "plot":
            plot.render(args.token, args.output)
            print(f"saved {args.output}")
        elif args.command == "keygen":
            print(secrets.token_urlsafe(16))  # 128 random bits
            print("Store this key somewhere safe: without it, nothing encrypted with it can be recovered.", file=sys.stderr)
        elif args.command == "saltgen":
            print(f"{SALT_NAME}={secrets.token_hex(SALT_BYTES)}")
            print("Back up this salt along with your key: losing either one loses the names.", file=sys.stderr)
        elif args.command == "tui":
            _run_tui()
        else:
            print(f"wavenc: salt: {found.source}", file=sys.stderr)
            if args.command == "hide":
                for path in unignored_env(args.dir):
                    print(f"wavenc: warning: git does not ignore {path}: add .env to .gitignore", file=sys.stderr)
                _rename_command(args, lambda name: hidden_name(name, args.key, args.hide_ext, salt))
            else:
                _rename_command(args, lambda name: revealed_name(name, args.key, salt))
    except (WavencError, ValueError, OSError) as e:
        print(f"wavenc: error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
