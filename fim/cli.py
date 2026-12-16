"""Command-line interface.

Exit codes (a contract that schedulers and scripts rely on):
  0  clean
  1  changes found, or some paths could not be checked
  2  error, or the baseline cannot be trusted
"""

import argparse
import os
import sys

from fim import __version__
from fim.baseline import BaselineError, build_baseline
from fim.compare import CompareError, compare, platform_is_case_insensitive
from fim.keys import ENV_KEY_FILE, KeyFileError, create_key_file, load_key
from fim.output import render_error_json, render_json, render_text, safe_text
from fim.scanner import ScanError, scan
from fim.signing import (
    UNTRUSTED_MESSAGE,
    UntrustedBaselineError,
    load_baseline,
    save_baseline,
)

EXIT_OK = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2

# How many "not covered" paths init lists before summarising the rest.
MAX_LISTED = 20

KEY_WARNING = """\
WARNING - protect this key:
  * Store it OUTSIDE every folder you monitor, ideally on a different machine.
    Anyone who can read it can forge a baseline that this tool will accept.
  * Back it up somewhere safe. Without it, existing baselines cannot be verified.
  * On Windows, Python's chmod can only set the read-only flag. It does NOT
    restrict who can read the file. Use NTFS permissions (ACLs) for that.
  * Never put the key in a command-line argument, a log or a repository."""

# Deliberately says nothing about WHICH check failed and reports no file results.
UNTRUSTED_NOTICE = (
    "BASELINE UNTRUSTED: the signature does not verify, so this baseline cannot "
    "be relied on. No file results are reported because they could not be trusted."
)


class _CliError(Exception):
    """Internal: stop the command and exit 2 with this (already safe) message."""


def _make_output_safe() -> None:
    # A Windows console may be unable to display some file-name characters.
    # Without this, printing such a name would crash the report.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def _is_inside(path, root) -> bool:
    child = os.path.normcase(os.path.realpath(path))
    parent = os.path.normcase(os.path.realpath(root))
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:  # different drives on Windows: cannot be inside
        return False


def _key_file_path(args):
    return args.key_file or os.environ.get(ENV_KEY_FILE) or None


def _load_key_and_guard_paths(args):
    """Load the key, refuse a key stored inside the monitored folder, and
    return (key, paths the scanner must skip)."""
    try:
        key = load_key(args.key_file)
    except KeyFileError as exc:
        raise _CliError(str(exc)) from exc

    key_path = _key_file_path(args)
    if key_path and _is_inside(key_path, args.root):
        raise _CliError(
            "the key file is inside the monitored folder. Anyone who can change "
            "files there could read it and forge a baseline. Move the key "
            "elsewhere, ideally to another machine."
        )
    exclude = [args.baseline] + ([key_path] if key_path else [])
    return key, exclude


def _warn_if_baseline_inside(args) -> None:
    if _is_inside(args.baseline, args.root):
        print(
            "WARNING: the baseline is inside the monitored folder. An attacker "
            "who can change files there could also delete it. Keep it elsewhere.",
            file=sys.stderr,
        )


def _case_insensitive(args) -> bool:
    if args.case_mode is None:
        return platform_is_case_insensitive()
    return args.case_mode


def _fail(args, status: str, message: str) -> int:
    if getattr(args, "json", False):
        print(render_error_json(status, message))
    elif status == "untrusted":
        print(UNTRUSTED_NOTICE, file=sys.stderr)
    else:
        print(f"error: {message}", file=sys.stderr)
    return EXIT_ERROR


def _add_folder_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("root", metavar="FOLDER", help="the folder to monitor")
    parser.add_argument(
        "--baseline", required=True, metavar="FILE",
        help="the baseline file (keep it outside the monitored folder)",
    )
    parser.add_argument(
        "--key-file", metavar="PATH",
        help="the key file (or set FIM_KEY_FILE, or FIM_KEY)",
    )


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
        "--key-file", required=True, metavar="PATH",
        help="where to create the key file (must not already exist)",
    )

    init = commands.add_parser(
        "init", help="record a signed baseline of a folder", allow_abbrev=False
    )
    _add_folder_arguments(init)

    check = commands.add_parser(
        "check", help="compare a folder with its signed baseline", allow_abbrev=False
    )
    _add_folder_arguments(check)
    check.add_argument("--json", action="store_true", help="print the result as JSON")
    check.set_defaults(case_mode=None)
    case = check.add_mutually_exclusive_group()
    case.add_argument(
        "--case-insensitive", dest="case_mode", action="store_const", const=True,
        help="treat A.txt and a.txt as the same file (default on Windows)",
    )
    case.add_argument(
        "--case-sensitive", dest="case_mode", action="store_const", const=False,
        help="treat A.txt and a.txt as different files (default elsewhere)",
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


def _print_uncovered(not_checked: dict) -> None:
    print(
        f"WARNING: {len(not_checked)} path(s) could not be read and are NOT "
        "covered by this baseline:",
        file=sys.stderr,
    )
    for path, reason in list(not_checked.items())[:MAX_LISTED]:
        print(f"  ? {safe_text(path)} - {safe_text(reason)}", file=sys.stderr)
    extra = len(not_checked) - MAX_LISTED
    if extra > 0:
        print(f"  ...and {extra} more", file=sys.stderr)


def _cmd_init(args: argparse.Namespace) -> int:
    try:
        key, exclude = _load_key_and_guard_paths(args)
        # lexists also catches a dangling symlink sitting at the baseline path.
        if os.path.lexists(args.baseline):
            raise _CliError(
                "baseline already exists; refusing to overwrite it "
                "(use the update command to re-baseline)"
            )
        _warn_if_baseline_inside(args)
        result = scan(args.root, exclude=exclude)
        body = build_baseline(result.entries, sequence=1)
        save_baseline(args.baseline, key, body)
    except (_CliError, BaselineError, ScanError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"error: cannot write the baseline ({type(exc).__name__})", file=sys.stderr)
        return EXIT_ERROR

    print(f"Baseline created: {safe_text(args.baseline)}")
    print(f"  Recorded {len(body['files'])} entries from {safe_text(args.root)}.")
    if result.not_checked:
        _print_uncovered(result.not_checked)
    if not result.entries and not result.not_checked:
        print(
            "WARNING: the monitored folder contains no files, so the baseline is "
            "empty. Any file added later will be reported as ADDED.",
            file=sys.stderr,
        )
    return EXIT_OK


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        key, exclude = _load_key_and_guard_paths(args)
        # Verify FIRST. Nothing below runs unless the signature is genuine.
        body = load_baseline(args.baseline, key)
        _warn_if_baseline_inside(args)
        result = scan(args.root, exclude=exclude)
        comparison = compare(body["files"], result, case_insensitive=_case_insensitive(args))
    except UntrustedBaselineError:
        return _fail(args, "untrusted", UNTRUSTED_MESSAGE)
    except (_CliError, BaselineError, ScanError, CompareError) as exc:
        return _fail(args, "error", str(exc))

    exit_code = EXIT_OK if comparison.is_clean else EXIT_CHANGES
    if args.json:
        print(render_json(comparison, body, exit_code))
    else:
        print(render_text(comparison, args.root, body))
    return exit_code


def main(argv=None) -> int:
    _make_output_safe()
    args = build_parser().parse_args(argv)
    handlers = {"keygen": _cmd_keygen, "init": _cmd_init, "check": _cmd_check}
    return handlers[args.command](args)
