import argparse
import json
import sys
from pathlib import Path

from . import verify_receipt
from .session import verify_session

RECORD = ("ROOT-KEY.md", "entries/commissioning/15.json", "entries/commissioning/18.json",
          "entries/commissioning/19.json", "trust/slh-dsa/witness-enrollment.json")
WIRE_LIMIT = 4000000
FILE_LIMIT = 512000


def _read(path, limit):
    with open(path, "rb") as f:
        return f.read(limit + 1)


def _receipt(args):
    try:
        raw = _read(args.file, WIRE_LIMIT)
    except OSError as e:
        sys.stderr.write("cannot read %s: %s\n" % (args.file, e.strerror))
        return 2
    if len(raw) > WIRE_LIMIT:
        sys.stderr.write("%s is larger than %d bytes\n" % (args.file, WIRE_LIMIT))
        return 2
    try:
        receipt = json.loads(raw)
    except (ValueError, UnicodeError):
        receipt = raw
    result = verify_receipt(receipt)
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    return 0 if result["match"] else 1


def _session(args):
    try:
        wire = _read(args.file, WIRE_LIMIT)
    except OSError as e:
        sys.stderr.write("cannot read %s: %s\n" % (args.file, e.strerror))
        return 2
    files = None
    if args.record is not None:
        files = {}
        for name in RECORD:
            path = Path(args.record) / name
            if path.is_file():
                files[name] = _read(path, FILE_LIMIT)
    result = verify_session(wire, files)
    for line in result["lines"]:
        sys.stdout.write(line + "\n")
    return result["exit_code"]


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m telos_receipt",
        description="Check a receipt or a TES session download offline.",
        epilog="verify-receipt checks the payload hash only; telos-verify is the full receipt check.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    receipt = commands.add_parser("verify-receipt", help="recompute a telos/0.1-unsigned receipt's payload hash; "
                                  "exit 0 match, 1 no match, 2 unreadable file")
    receipt.add_argument("file")
    receipt.set_defaults(run=_receipt)
    session = commands.add_parser("verify-session", help="check a TES session download; exit code as verify_session")
    session.add_argument("file")
    session.add_argument("--record", metavar="DIR", help="folder holding the Record of Trust files")
    session.set_defaults(run=_session)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
