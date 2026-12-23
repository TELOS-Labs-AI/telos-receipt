"""Sessions recorded after a second purpose amendment, and the chain that carries them.

The record in two-transition-session.json is synthetic. Throwaway keys signed it.
Row 20 is the first amendment, row 21 a session under it, row 22 the second
amendment, row 23 the downloaded session, and row 24 a decision on that session.
`plain_row` is another row 23, for a download that holds no readings.
Rows 22 and later carry two signatures.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

from telos_receipt import session, verify_session

session_python = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")

FIXTURE = Path(__file__).parent / "fixtures" / "two-transition-session.json"
ANSWER = "ANSWER READINGS MATCH RECORDED ROWS"
OTHER = "f" * 64


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class Record:
    def __init__(self, monkeypatch):
        data = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.rows, self.trust, self.session = data["rows"], data["trust"], data["session"].encode()
        self.plain_session, self.plain_row = data["plain_session"].encode(), data["plain_row"]
        self.earlier_site_decision = data["stale_site_decision"]
        self.public = {name: text.encode() for name, text in data["public"].items()}
        load = session._load_checker

        def with_fixture_trust():
            checker = load()
            checker.PUBLIC_TRUST = self.trust
            return checker

        monkeypatch.setattr(session, "_load_checker", with_fixture_trust)

    def check(self, rows=None, raw=None):
        rows = self.rows if rows is None else rows
        raw = self.session if raw is None else raw
        head = [b"TES-SESSION-BUNDLE/2", b"sha256:" + hashlib.sha256(raw).hexdigest().encode(), base64.b64encode(raw)]
        return verify_session(b"\n".join([*head, base64.b64encode(packed(rows[3])),
                                          base64.b64encode(packed(rows)), b""]), self.public)


@pytest.fixture
def record(monkeypatch):
    return Record(monkeypatch)


def accepted(result, checks=7):
    assert (result["exit_code"], result["reason"]) == (0, None), result["lines"]
    assert list(result["checks"].values()) == ["PASS"] * checks


def refused(result, reason):
    assert (result["exit_code"], result["reason"]) == (1, reason), result["lines"]


@session_python
def test_session_after_the_second_amendment_verifies(record):
    """This download holds no answer reading, so only the chain is under test."""
    result = record.check([*record.rows[:3], record.plain_row], record.plain_session)
    accepted(result, checks=6)
    assert ANSWER not in result["checks"]
    assert any(line.startswith("PQ coverage: SLH-DSA-SHA2-128s + Ed25519; rows 22-23 inclusive;")
               for line in result["lines"])


@session_python
def test_attested_direct_turn_answer_reading_verifies(record):
    turn = json.loads(record.session)["turns"][0]
    assert turn["answer_reading"]["availability"] == "available" and turn["pointer"] is None
    result = record.check(record.rows[:4])
    accepted(result)
    assert result["checks"][ANSWER] == "PASS"


def test_published_pins_hold_both_amendments_in_order():
    checker = session._load_checker()
    pins = checker.transitions_of(checker.PUBLIC_TRUST)
    assert [item["label"] for item in pins] == ["TLink 020", "TLink 022"]
    assert pins[1]["row_hash"] == "136d16b69154a3719f09e339a6d9ef86b523b2c7258ccb22d0c6fb3bcabc1246"


@session_python
def test_decision_uses_the_site_named_by_the_amendment_in_force(record):
    sites = [record.rows[i]["maker_evidence"]["authorization_receipt"]["rp_id"] for i in (0, 2)]
    assert sites == ["first.example", "second.example"]
    accepted(record.check())
    refused(record.check([*record.rows[:4], record.earlier_site_decision]), "DECISION_RECEIPT_FIELDS")


@pytest.mark.parametrize("pins", [
    lambda t: t[:1],
    lambda t: t[1:],
    lambda t: [t[0], {**t[1], "row_hash": None}],
], ids=["second-missing", "first-missing", "second-pending"])
@session_python
def test_session_needs_both_amendments_pinned(record, pins):
    accepted(record.check())
    record.trust["transitions"] = pins(record.trust["transitions"])
    refused(record.check(), "FORMAT")


def reseal_amendment(record):
    """A well-formed second amendment that is not the pinned one."""
    row = record.rows[2]
    row["authority_source"] = "other"
    row["this_hash"] = session._load_checker().digest_amendment(row)


def flip_ed25519(record):
    envelope = record.rows[2]["signature_envelope"]
    value = envelope["signature_hex"]
    envelope["signature_hex"] = value[:-2] + ("00" if value[-2:] != "00" else "01")


def flip_slh_dsa(record):
    envelope = record.rows[2]["signature_envelope"]["pq"]
    raw = bytearray(base64.b64decode(envelope["value"]))
    raw[-1] ^= 1
    envelope["value"] = base64.b64encode(raw).decode()


@pytest.mark.parametrize(("change", "reason"), [
    (lambda r: r.rows[2].update(authority_source="other"), "ROW_EDITED"),
    (reseal_amendment, "HEAD_MISMATCH"),
    (flip_ed25519, "SIGNATURE_INVALID"),
    (flip_slh_dsa, "PQ_SIGNATURE_INVALID"),
    (lambda r: r.rows[2]["signature_envelope"].pop("pq"), "PQ_MISSING"),
    (lambda r: r.rows[2]["signature_envelope"].update(extra=1), "PQ_EXTRA"),
    (lambda r: r.rows[2]["signature_envelope"].pop("alg"), "PQ_MISSING"),
    (lambda r: r.rows[2].update(schema_version="telos.lineage.pa_amendment/0.1"), "PQ_VERSION"),
], ids=["edited", "not-pinned", "ed25519", "slh-dsa", "one-signature", "extra-field", "missing-field", "version"])
@session_python
def test_changed_second_amendment_is_refused_with_its_reason(record, change, reason):
    accepted(record.check())
    change(record)
    refused(record.check(), reason)


def third(**changes):
    return {"label": "TLink 024", "predecessor_pa": "c" * 64, "successor_pa": "d" * 64, "body_sha256": "1" * 64,
            "row_hash": "e" * 64, **changes}


def pin_list():
    return [third(label="TLink 020", predecessor_pa="a" * 64, successor_pa="b" * 64, row_hash="2" * 64),
            third(label="TLink 022", predecessor_pa="b" * 64, successor_pa="c" * 64, row_hash="3" * 64), third()]


def edit_pin(index, **changes):
    def change(trust):
        trust["transitions"][index].update(changes)
    return change


@pytest.mark.parametrize("change", [
    lambda t: t.update(transition=None),
    lambda t: t.update(transitions=tuple(t["transitions"])),
    lambda t: t["transitions"][2].update(extra=1),
    edit_pin(2, label="TLink 24"),
    edit_pin(2, label="TLink 021"),
    edit_pin(2, label="TLink 022"),
    edit_pin(2, predecessor_pa=OTHER),
    edit_pin(2, successor_pa="short"),
    edit_pin(2, successor_pa="c" * 64),
    edit_pin(2, successor_pa="b" * 64),
    edit_pin(2, row_hash="3" * 64),
    edit_pin(2, row_hash="short"),
    edit_pin(2, body_sha256=None),
    edit_pin(2, row_hash=None, body_sha256="short"),
    edit_pin(1, row_hash=None),
], ids=["both-keys", "not-a-list", "extra-field", "label", "number-goes-back", "number-repeats", "broken-link",
        "successor-format", "no-change", "successor-repeats", "row-repeats", "row-format", "body-missing",
        "pending-body-format", "active-after-pending"])
def test_amendment_pins_are_refused_for_one_fault(change):
    checker = session._load_checker()
    trust = {"transitions": pin_list()}
    assert [item["label"] for item in checker.transitions_of(trust)] == ["TLink 020", "TLink 022", "TLink 024"]
    change(trust)
    with pytest.raises(checker.Invalid, match="^FORMAT$"):
        checker.transitions_of(trust)


def test_pending_and_absent_amendment_pins_are_not_in_force():
    checker = session._load_checker()
    pins = pin_list()
    pins[2].update(row_hash=None, body_sha256=None)
    assert [item["label"] for item in checker.transitions_of({"transitions": pins})] == ["TLink 020", "TLink 022"]
    assert [item["label"] for item in checker.transitions_of({"transition": pins[0]})] == ["TLink 020"]
    assert checker.transitions_of({"transition": None}) == checker.transitions_of({}) == ()
    with pytest.raises(checker.Invalid, match="^FORMAT$"):
        checker.transitions_of(None)


def rechain(record):
    """Recompute every hash and pin from row 21 on. Only the signatures stay stale."""
    checker, rows = session._load_checker(), record.rows
    for index, digest in ((1, checker.digest_row), (2, checker.digest_amendment), (3, checker.digest_row)):
        rows[index]["parent_hash"] = rows[index - 1]["this_hash"]
        if index == 3:
            rows[3]["purpose_row_hash"] = rows[2]["this_hash"]
        rows[index]["this_hash"] = digest(rows[index])
    record.trust["pq_epoch"]["predecessor"] = rows[1]["this_hash"]
    record.trust["transitions"][1]["row_hash"] = rows[2]["this_hash"]


@session_python
def test_each_session_row_names_the_purpose_in_force(record):
    accepted(record.check(record.rows[:4]))
    record.rows[1]["timestamp"] = "2026-12-20T10:00:01Z"
    rechain(record)
    refused(record.check(record.rows[:4]), "SIGNATURE_INVALID")  # the chain itself still holds
    record.rows[1]["pa_hash"] = OTHER
    rechain(record)
    refused(record.check(record.rows[:4]), "HEAD_MISMATCH")


@session_python
def test_first_amendment_must_replace_the_published_purpose(record):
    accepted(record.check())
    record.trust["transitions"][0]["predecessor_pa"] = OTHER
    refused(record.check(), "HEAD_MISMATCH")


def test_structure_check_follows_the_pinned_amendments(record):
    checker = session._load_checker()
    row, epoch = record.rows[3], record.trust["pq_epoch"]

    def structure():
        return checker.validate_attestation_response(
            {"row": row, "chain": record.rows[:4]}, row["bundle_sha256"], row["pa_hash"], trust=record.trust,
            shape_view=lambda entry, number: checker.epoch_view(entry, number, epoch))

    structure()
    record.rows[2]["parent_hash"] = OTHER
    with pytest.raises(checker.Invalid, match="^FORMAT$"):
        structure()


def test_purpose_approval_is_looked_up_by_the_mounted_purpose():
    checker = session._load_checker()
    too_long = b" " * (checker.PURPOSE_ROW_MAX + 1)
    for pin in checker.PUBLIC_TRUST["transitions"]:
        with pytest.raises(checker.Invalid, match="^ROW_SIZE$"):  # past the lookup
            checker.verify_purpose_approval(too_long, pin["successor_pa"])
    with pytest.raises(checker.Invalid, match="^MOUNT_MISMATCH$"):
        checker.verify_purpose_approval(too_long, OTHER)
