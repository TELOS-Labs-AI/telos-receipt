"""Offline TES session verification with the published checker and Record pins."""
import hashlib
import sys
from pathlib import Path
from types import ModuleType

_CHECKER = Path(__file__).with_name("_session_vendor") / "verify_session_record.py"
_CHECKER_SHA256 = "64cf3fe75fb76ae85e5829159bd5c519287a4e6fedc2488a224120d367e5e151"


def _load_checker():
    source = _CHECKER.read_bytes()
    if hashlib.sha256(source).hexdigest() != _CHECKER_SHA256:
        raise OSError("session checker digest mismatch")
    checker = ModuleType("_tes_session_checker")
    checker.__file__ = str(_CHECKER)
    # Execute exactly the bytes just checked. The checker pins its own companion.
    exec(compile(source, str(_CHECKER), "exec"), checker.__dict__)  # nosec B102
    return checker


def _backend(unavailable):
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise unavailable() from None

    def verify(public_hex, signature, message):
        try:
            public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
            public.verify(signature, message)
        except (InvalidSignature, ValueError, TypeError):
            return False
        except UnsupportedAlgorithm:
            raise unavailable() from None
        return True

    return verify


def verify_session(wire: bytes, public_files: dict[str, bytes] | None = None) -> dict:
    """Check session bytes against separately supplied published Record files.

    The exit code and ordered lines preserve the checker output. The remaining
    fields select only results the checker actually emitted.
    """
    try:
        checker = _load_checker()
    except OSError:
        code, lines = 2, ["UNAVAILABLE: DEPENDENCY"]
    else:
        if sys.version_info < (3, 11):
            code, lines = 2, ["UNAVAILABLE: USAGE OR PYTHON VERSION", checker.LIMITS]
        else:
            read_public = public_files.__getitem__ if type(public_files) is dict else None
            code, lines = checker.verify_bytes(
                wire, read_public=read_public, dependency=lambda: _backend(checker.DependencyUnavailable)
            )

    def first_line(*prefixes):
        return next((line for line in lines if line.startswith(prefixes)), None)

    reason = first_line("REASON: ", "UNAVAILABLE: ")
    return {
        "exit_code": code,
        "lines": lines,
        "checks": {line.split(": ", 1)[1]: line.split(": ", 1)[0]
                   for line in lines if line.startswith(("PASS: ", "FAIL: "))},
        "reason": reason.partition(": ")[2] if reason else None,
        "coverage": first_line("COVERAGE ", "Session projection coverage: "),
        "attestation": first_line("NOT ATTESTED", "PAYLOAD ORIGIN FIELD:"),
    }
