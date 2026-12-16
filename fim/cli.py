"""Command-line interface.

Exit codes (a contract that schedulers and scripts rely on):
  0  clean
  1  changes found
  2  error, or the baseline cannot be trusted
"""

import argparse
import sys

from fim import __version__
from fim.keys import KeyFileError, create_key_file

EXIT_OK = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2

KEY_WARNING = """\
WARNING - protect this key:
  * Store it OUTSIDE every folder you monitor, ideally on a different machine.
    Anyone who can read it can forge a baseline that this tool will accept.
  * Back it up somewhere safe. Without it, existing baselines cannot be verified.
  * On Windows, Python's chmod can only set the read-only flag. It does NOT
    restrict who can read the file. Use NTFS permissions (ACLs) for that.
  * Never put the key in a command-line argument, a log or a repository."""


def build_parser() -> argparse.ArgumentParser:
    # allow_abbrev=False: otherwise "--key" would silently match "--key-file",
    # inviting people to type a key on the command line.
    parser = argparse.ArgumentParser(
        prog="fim",
        description="File integrity monitor with an HMAC-signed baseline.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser(
        "keygen", help="create a new random signing key file", allow_abbrev=False
    )
    keygen.add_argument(
        "--key-file",
        required=True,
        metavar="PATH",
        help="where to create the key file (must not already exist)",
    )
    return parser


def _cmd_keygen(args: argparse.Namespace) -> int:
    try:
        create_key_file(args.key_file)
    except KeyFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    # Print the location only. The key itself is never printed anywhere.
    print(f"Key file created: {args.key_file}")
    print(KEY_WARNING, file=sys.stderr)
    return EXIT_OK


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "keygen":
        return _cmd_keygen(args)
    return EXIT_ERROR  # unreachable while every command is handled above
