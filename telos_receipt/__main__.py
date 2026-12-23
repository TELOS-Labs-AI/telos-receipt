import argparse
import json
import os
import stat
from pathlib import Path

from . import RECEIPT_VERSION, _pairs, _result, verify_receipt
from .native import _answer, _write
from .session import verify_session

RECORD = ("ROOT-KEY.md", "entries/commissioning/15.json", "entries/commissioning/18.json",
          "entries/commissioning/19.json", "trust/slh-dsa/witness-enrollment.json")
WIRE_LIMIT = 4000000
FILE_LIMIT = 512000
NO_MATCH = 1
VERSION_ONLY = ("this command checks telos/0.1-unsigned receipts only; "
                "use telos-verify for any other receipt_version")
UNSHOWN = "a value this line cannot show"


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(0, "not a file")
        with open(fd, "rb", closefd=False) as f:
            return f.read(limit + 1)
    finally:
        os.close(fd)


def _load(path, limit):
    try:
        raw = _read(path, limit)
    except OSError as e:
        return None, "cannot read %s: %s" % (path, e.strerror)
    if len(raw) > limit:
        return None, "%s is too large: over %d bytes" % (path, limit)
    return raw, None


def _refuse(problem):
    _write("stderr", problem + "\n")
    return 2


def _line(result):
    try:
        return json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    except (ValueError, RecursionError):
        return _line({**result, "stated_integrity_hash": UNSHOWN})


def _receipt(args):
    raw, problem = _load(args.file, WIRE_LIMIT)
    if problem:
        return _refuse(problem)
    repeated = []
    try:
        receipt = json.loads(raw, object_pairs_hook=_pairs(repeated))
    except (ValueError, UnicodeError, RecursionError):
        receipt = raw
    if repeated:
        result = _result(False, None, "repeated key: " + json.dumps(repeated[0]))
    elif type(receipt) is dict and receipt.get("receipt_version") != RECEIPT_VERSION:
        result = _result(False, None, VERSION_ONLY)
    else:
        result = verify_receipt(receipt)
    return _answer(_line(result), 0 if result["match"] else NO_MATCH)


def _session(args):
    wire, problem = _load(args.file, WIRE_LIMIT)
    if problem:
        return _refuse(problem)
    files = None
    missing = []
    if args.record is not None:
        try:
            folder = Path(args.record).is_dir()
        except OSError as e:
            return _refuse("cannot read %s: %s" % (args.record, e.strerror))
        if not folder:
            return _refuse("%s is not a folder" % args.record)
        files = {}
        for name in RECORD:
            path = Path(args.record) / name
            try:
                files[name] = _read(path, FILE_LIMIT)
            except FileNotFoundError:
                missing.append(path)
            except OSError as e:
                return _refuse("cannot read %s: %s" % (path, e.strerror))
    result = verify_session(wire, files)
    code = _answer("".join(line + "\n" for line in result["lines"]), result["exit_code"])
    if result["reason"] == "IO":
        for path in missing:
            _write("stderr", "not found: %s\n" % path)
    return code


class _Parser(argparse.ArgumentParser):
    def print_help(self, file=None):
        raise SystemExit(_answer(self.format_help(), 0))

    def _print_message(self, message, file=None):
        try:
            super()._print_message(message, file)
        except (AttributeError, OSError):
            pass


def main(argv=None):
    parser = _Parser(
        prog="python -m telos_receipt",
        description="Check a receipt or a TES session download offline.",
        epilog="verify-receipt checks the payload hash only; telos-verify is the full receipt check.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    receipt = commands.add_parser("verify-receipt", help="recompute a telos/0.1-unsigned receipt's payload hash; "
                                  "exit 0: match; exit 1: does not match, or is not a receipt; "
                                  "exit 2: the file cannot be read, or the result cannot be written")
    receipt.add_argument("file")
    receipt.set_defaults(run=_receipt)
    session = commands.add_parser("verify-session", help="check a TES session download; exit code as verify_session")
    session.add_argument("file")
    session.add_argument("--record", metavar="DIR", help="folder holding the Record of Trust files")
    session.set_defaults(run=_session)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        _write("stdout", "")
        _write("stderr", "")
        raise
    return args.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
