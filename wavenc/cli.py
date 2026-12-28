"""Command line for wavenc. Experimental, NOT SECURE."""
import argparse
import secrets
import sys
from pathlib import Path

from . import plot
from .core import decrypt, encrypt
from .files import WavencError, hidden_name, plan_renames, rename_all, revealed_name
from .keys import read_key


def _rename_command(args, new_name) -> None:
    plan = plan_renames(args.dir, args.recursive, new_name)
    if not args.dry_run:
        rename_all(plan)
    for src, dst in plan:
        print(f"{src.relative_to(args.dir)} → {dst.name}")
    print(f"{len(plan)} file(s) {'would be ' if args.dry_run else ''}renamed")


def _run_tui() -> None:
    try:
        from .tui import WavencApp
    except ImportError as e:
        raise WavencError(f"the TUI needs textual: pip install textual ({e})") from None
    WavencApp().run()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wavenc", description="Standing-wave filename obfuscation. NOT SECURE.")
    commands = parser.add_subparsers(dest="command", required=True)

    enc = commands.add_parser("enc", help="obfuscate one name")
    enc.add_argument("name")
    dec = commands.add_parser("dec", help="recover one name")
    dec.add_argument("token")
    draw = commands.add_parser("plot", help="draw a token's wave as a PNG")
    draw.add_argument("token")
    draw.add_argument("output", nargs="?", type=Path, default=Path("wave.png"), help="default: wave.png")

    commands.add_parser("keygen", help="print a new random key")
    commands.add_parser("tui", help="open the terminal app (also the default with no arguments)")

    hide = commands.add_parser("hide", help="obfuscate every file name in a directory")
    hide.add_argument("--hide-ext", action="store_true", help="encrypt the extension too")
    reveal = commands.add_parser("reveal", help="undo hide")
    for sub in (hide, reveal):
        sub.add_argument("dir", type=Path)
        sub.add_argument("--recursive", action="store_true", help="include files in subdirectories")
        sub.add_argument("--dry-run", action="store_true", help="print old → new without renaming")
    for sub in (enc, dec, hide, reveal):
        sub.add_argument("key", nargs="?", help="visible in shell history: better leave it out and be asked")
        sub.add_argument("--key-file", type=Path, metavar="PATH", help="read the key from the first line of a file")
    return parser


def _options_first(argv: list[str]) -> list[str]:
    """Reorder to: command, options, "--", everything else.

    Tokens, names and keys may start with "-", and only "--" makes argparse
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
        if arg in ("-h", "--help") or arg.startswith("--key" if command in ("enc", "dec", "plot") else "-"):
            options.append(arg)
            if arg == "--key-file" and rest:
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
            args.key = read_key(args.key, args.key_file, confirm=args.command == "hide")
        if args.command == "enc":
            print(encrypt(args.name, args.key))
        elif args.command == "dec":
            print(decrypt(args.token, args.key))
        elif args.command == "plot":
            plot.render(args.token, args.output)
            print(f"saved {args.output}")
        elif args.command == "keygen":
            print(secrets.token_urlsafe(16))  # 128 random bits
            print("Store this key somewhere safe: without it, hidden names cannot be recovered.", file=sys.stderr)
        elif args.command == "tui":
            _run_tui()
        elif args.command == "hide":
            _rename_command(args, lambda name: hidden_name(name, args.key, args.hide_ext))
        else:
            _rename_command(args, lambda name: revealed_name(name, args.key))
    except (WavencError, ValueError, OSError) as e:
        print(f"wavenc: error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
