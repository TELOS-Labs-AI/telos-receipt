"""Decision receipts must use the relying party established by the public Record."""
import pytest

from telos_receipt import session


def test_decision_receipt_requires_independent_rp():
    checker = session._load_checker()
    credential = "a" * 64
    expected_rp = "record.example"
    stamp = "2026-01-01T00:00:00Z"
    for decision in ("approve", "decline"):
        payload = {"decision": decision, "reading_row_hash": "b" * 64}
        row = {**payload, "command_id": "cmd_0000000000000000", "decided_at": stamp, "timestamp": stamp}
        receipt = {
            **checker.RECEIPT_FIXED, "credential_id_hash": credential, "command_id": row["command_id"],
            "telos_mutated": False, "chain_appended": False, "verified_at_utc": stamp,
            "expires_at_utc": "2026-01-02T00:00:00Z",
            "payload_canonical_json_sha256": checker.decision_canonical_sha256(payload),
        }

        def check(claimed, expected):
            body = {**receipt, "rp_id": claimed}
            digest = checker.decision_canonical_sha256(body)
            bound = {**row, "chamber_receipt": {**body, "receipt_sha256": digest}, "chamber_receipt_sha256": digest}
            checker.check_decision_receipt(bound, {"decision_credential": credential}, expected)

        check(expected_rp, expected_rp)
        for claimed, expected in (("other.example", expected_rp), (expected_rp, None), (None, None), ("", "")):
            with pytest.raises(checker.Invalid, match="^DECISION_RECEIPT_FIELDS$"):
                check(claimed, expected)
