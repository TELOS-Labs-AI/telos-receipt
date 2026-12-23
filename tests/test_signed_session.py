"""Exercise the SDK's installed Ed25519 backend and published signed-session path."""
import hashlib
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from telos_receipt import session, verify_session

session_python = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")


def test_ed25519_adapter_rejects_changed_signature():
    # The checker verifies the ASCII hex digest of each entry.
    message = hashlib.sha256(b"ephemeral session entry").hexdigest().encode("ascii")
    key = Ed25519PrivateKey.generate()
    public_hex = key.public_key().public_bytes_raw().hex()
    signature = key.sign(message)
    changed = bytes([signature[0] ^ 1]) + signature[1:]

    verify = session._backend(Exception)
    assert verify(public_hex, signature, message) is True
    assert verify(public_hex, changed, message) is False
    assert verify(public_hex[:-2], signature, message) is False


@session_python
def test_signed_session_reports_missing_crypto(monkeypatch):
    # Published TES sample and four public Record files, kept byte-exact.
    fixture = Path(__file__).parent / "fixtures" / "signed-session"
    wire = (fixture / "tes-signed-sample.txt").read_bytes()
    names = ("ROOT-KEY.md", "entries/commissioning/15.json",
             "entries/commissioning/18.json", "entries/commissioning/19.json")
    record = {name: (fixture / name).read_bytes() for name in names}
    result = verify_session(wire, record)
    assert result["exit_code"] == 0
    assert list(result["checks"].values()) == ["PASS"] * 6

    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.ed25519", None)
    blocked = verify_session(wire, record)
    assert (blocked["exit_code"], blocked["reason"]) == (2, "DEPENDENCY")
    assert blocked["attestation"] is None
    assert "WITNESS SIGNATURES VERIFY UNDER ROW-15 KEY" not in blocked["checks"]
