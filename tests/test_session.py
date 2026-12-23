"""Public session checks on synthetic unsigned bytes; no signing material required."""
import base64
import hashlib
import json
import sys

import pytest

import telos_receipt

session_python = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")


def unsigned_session():
    payload = {
        "schema": "tes.page.session-bundle/1", "scope": "retained served projections",
        "anchor": None, "total": None, "window_complete": False, "tool_reading": "reading not recorded",
        "origin": "unauthenticated", "coverage": "incomplete",
        "turns": [{"question_reading": {"availability": "unavailable", "card_id": "synthetic_sample_1"},
                   "answer_reading": {"availability": "unavailable"}, "snapshot": None, "disposition": None}],
    }
    raw = json.dumps(payload).encode()
    return b"\n".join((b"TES-SESSION-BUNDLE/1", b"sha256:" + hashlib.sha256(raw).hexdigest().encode(),
                       base64.b64encode(raw), b""))


@session_python
def test_session_reports_checks_and_coverage_separately():
    wire = unsigned_session()
    result = telos_receipt.verify_session(wire)
    assert result["exit_code"] == 3
    assert result["checks"] == {"BUNDLE PAYLOAD MATCHES RECORDED DIGEST": "PASS"}
    assert result["attestation"] == "NOT ATTESTED"
    assert result["coverage"].startswith("COVERAGE INCOMPLETE;")
    assert result["reason"] is None
    assert result["coverage"] in result["lines"]

    truncated = telos_receipt.verify_session(wire[:-1])
    assert truncated["exit_code"] == 1
    assert truncated["checks"] == {"BUNDLE PAYLOAD MATCHES RECORDED DIGEST": "FAIL"}
    assert truncated["reason"] == "TRUNCATED"
    assert truncated["coverage"] is None
    assert truncated["attestation"] is None

    oversized = telos_receipt.verify_session(b" " * 4_000_001)
    assert oversized["exit_code"] == 2
    assert oversized["reason"] == "INPUT SIZE"
    assert oversized["checks"] == {}


@session_python
def test_checker_pin_precedes_execution(tmp_path, monkeypatch):
    from telos_receipt import session

    wire = unsigned_session()
    assert telos_receipt.verify_session(wire)["exit_code"] == 3
    path = tmp_path / "verify_session_record.py"
    path.write_text("raise AssertionError('unchecked source ran')", encoding="utf-8")
    monkeypatch.setattr(session, "_CHECKER", path)
    for attempt in range(2):
        result = telos_receipt.verify_session(wire)
        assert result["exit_code"] == 2
        assert result["reason"] == "DEPENDENCY"
        assert result["checks"] == {}
        if attempt == 0:
            path.unlink()


@session_python
def test_session_python_floor_preserves_base_receipts(monkeypatch):
    wire = unsigned_session()
    assert telos_receipt.verify_session(wire)["exit_code"] == 3
    with monkeypatch.context() as patch:
        patch.setattr(sys, "version_info", (3, 10))
        result = telos_receipt.verify_session(wire)
        receipt = telos_receipt.build_receipt("note", {}, "sample")
        assert telos_receipt.verify_receipt(receipt)["match"]
    assert (result["exit_code"], result["reason"]) == (2, "USAGE OR PYTHON VERSION")


@session_python
def test_companion_pin_beside_valid_pair(tmp_path, monkeypatch):
    from telos_receipt import session

    checker = tmp_path / "verify_session_record.py"
    companion = tmp_path / "verify_bundle.py"
    checker.write_bytes(session._CHECKER.read_bytes())
    companion.write_bytes(session._CHECKER.with_name(companion.name).read_bytes())
    monkeypatch.setattr(session, "_CHECKER", checker)
    wire = unsigned_session()
    assert telos_receipt.verify_session(wire)["exit_code"] == 3
    companion.write_bytes(companion.read_bytes() + b"\n")
    result = telos_receipt.verify_session(wire)
    assert (result["exit_code"], result["reason"], result["checks"]) == (2, "DEPENDENCY", {})
