"""Session records that need both Ed25519 and SLH-DSA-SHA2-128s signatures.

The record in two-signature-session.json is synthetic. Throwaway OpenSSL keys
signed it, so its signatures are independent of the verifier under test.
"""
import base64
import hashlib
import json
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from telos_receipt import session, verify_session

session_python = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")

FIXTURES = Path(__file__).parent / "fixtures"
SIGNED = FIXTURES / "signed-session"
ENROLLMENT = "trust/slh-dsa/witness-enrollment.json"
COVERAGE = ("PQ coverage: SLH-DSA-SHA2-128s + Ed25519; rows 21-23 inclusive; Witness rows 1; root links 2; "
            "root-signed Witness enrollment verified")


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def flip(value):
    raw = bytearray(base64.b64decode(value))
    raw[-1] ^= 1
    return base64.b64encode(raw).decode()


class Record:
    def __init__(self, monkeypatch):
        data = json.loads((FIXTURES / "two-signature-session.json").read_bytes())
        self.rows, self.trust = data["rows"], data["trust"]
        self.one_signature_row = data["legacy_suffix"]
        self.public = {name: text.encode() for name, text in data["public"].items()}
        self.enrollment = self.trust["pq_epoch"]["enrollment_file"]
        self.header = (SIGNED / "tes-signed-sample.txt").read_bytes().splitlines()[:3]
        load = session._load_checker

        def with_fixture_trust():
            checker = load()
            checker.PUBLIC_TRUST = self.trust
            return checker

        monkeypatch.setattr(session, "_load_checker", with_fixture_trust)

    def check(self, rows=None, edit=lambda raw: raw):
        rows = self.rows if rows is None else rows
        wire = b"\n".join([*self.header, base64.b64encode(packed(rows[-1])),
                           base64.b64encode(edit(packed(rows))), b""])
        return verify_session(wire, self.public)

    def accept(self):
        result = self.check()
        assert (result["exit_code"], result["reason"]) == (0, None), result["lines"]
        assert list(result["checks"].values()) == ["PASS"] * 6
        assert COVERAGE in result["lines"]

    def refuse(self, reason, code=1, **kwargs):
        result = self.check(**kwargs)
        assert (result["exit_code"], result["reason"]) == (code, reason), result["lines"]
        assert not any(line.startswith("PQ coverage:") for line in result["lines"])


@pytest.fixture
def record(monkeypatch):
    value = Record(monkeypatch)
    value.accept()  # every refusal below starts from a record that passes
    return value


@pytest.mark.parametrize("index", [1, 2, 3], ids=["enrollment-link", "key-link", "session"])
@pytest.mark.parametrize(("scheme", "reason"), [("ed", "SIGNATURE_INVALID"), ("pq", "PQ_SIGNATURE_INVALID")])
@session_python
def test_each_row_needs_both_signatures(record, index, scheme, reason):
    envelope = record.rows[index]["signature_envelope"]
    slot = envelope if scheme == "ed" else envelope["pq"]
    slot["value"] = flip(slot["value"])
    record.refuse(reason)


def edit_pq(**changes):
    return lambda record: record.rows[-1]["signature_envelope"]["pq"].update(changes)


def short_signature(record):
    pq = record.rows[-1]["signature_envelope"]["pq"]
    pq["value"] = base64.b64encode(base64.b64decode(pq["value"])[:-1]).decode()


def respelled_signature(record):
    """Same bytes once decoded: only the unused low bits of the last base64 character change."""
    pq = record.rows[-1]["signature_envelope"]["pq"]
    original, last = pq["value"], pq["value"][-2]
    pq["value"] = original[:-2] + chr(ord(last) + 1) + "="
    assert base64.b64decode(pq["value"]) == base64.b64decode(original)


def reseal(row):
    row["this_hash"] = session._load_checker().digest_row(row)


def root_key_named_in_row(record):
    record.rows[-1]["pq_key_id"] = record.rows[1]["pq_key_id"]
    reseal(record.rows[-1])


CHANGES = {
    "respelled-signature": ("PQ_ENCODING", respelled_signature),
    "root-key-named-in-row": ("PQ_ROLE", root_key_named_in_row),
    "second-signature-removed": ("PQ_MISSING", lambda r: r.rows[-1]["signature_envelope"].pop("pq")),
    "extra-field": ("PQ_EXTRA", edit_pq(algorithm="extra")),
    "not-base64": ("PQ_ENCODING", edit_pq(value="***")),
    "short-signature": ("PQ_LENGTH", short_signature),
    "unknown-key": ("PQ_UNKNOWN_ID", edit_pq(key_id="sha256:" + "0" * 64)),
    "root-key-on-witness-row": ("PQ_ROLE", lambda r: edit_pq(key_id=r.rows[1]["pq_key_id"])(r)),
    "unknown-version": ("PQ_VERSION",
                        lambda r: r.rows[-1].update(schema_version="telos.lineage.session_attestation/0.3")),
    "wrong-starting-point": ("PQ_TRANSITION", lambda r: r.trust["pq_epoch"].update(predecessor="0" * 64)),
    "edited-row": ("ROW_EDITED", lambda r: r.rows[-1].update(timestamp="2026-12-05T12:00:01Z")),
}


@pytest.mark.parametrize("name", CHANGES)
@session_python
def test_changed_record_is_refused_with_its_reason(record, name):
    reason, change = CHANGES[name]
    change(record)
    record.refuse(reason)


@session_python
def test_repeated_field_is_refused(record):
    record.refuse("PQ_DUPLICATE", edit=lambda raw: raw.replace(b'"pq":{', b'"pq":{"key_id":"other",', 1))


@session_python
def test_one_signature_row_is_refused_only_after_the_change(record):
    rows = [record.rows[0], record.one_signature_row]
    record.refuse("PQ_DOWNGRADE", rows=rows)
    del record.trust["pq_epoch"]
    assert record.check(rows)["exit_code"] == 0


@pytest.mark.parametrize(("scheme", "reason"), [("ed", "SIGNATURE_INVALID"), ("pq", "PQ_SIGNATURE_INVALID")])
@session_python
def test_enrollment_needs_both_root_signatures(record, scheme, reason):
    certificate = json.loads(record.public[record.enrollment])
    envelope = certificate["signature_envelope"]
    slot = envelope if scheme == "ed" else envelope["pq"]
    slot["value"] = flip(slot["value"])
    record.public[record.enrollment] = packed(certificate)
    record.trust["files"][record.enrollment] = hashlib.sha256(packed(certificate)).hexdigest()
    record.refuse(reason)


@pytest.mark.parametrize(("field", "value", "resealed", "reason"), [
    ("ceremony_id", "other", False, "ROW_EDITED"),
    ("key_role", "root", True, "PQ_ROLE"),
])
@session_python
def test_enrollment_contents_are_checked_before_its_signatures(record, field, value, resealed, reason):
    certificate = json.loads(record.public[record.enrollment])
    assert certificate[field] != value
    certificate[field] = value
    if resealed:
        reseal(certificate)
    record.public[record.enrollment] = packed(certificate)
    record.trust["files"][record.enrollment] = hashlib.sha256(packed(certificate)).hexdigest()
    record.refuse(reason)


@session_python
def test_enrollment_file_must_be_supplied_and_unchanged(record):
    original = record.public[record.enrollment]
    record.public[record.enrollment] = original + b" "
    record.refuse("ROW_EDITED")
    del record.public[record.enrollment]
    record.refuse("IO", code=2)


@pytest.mark.parametrize("failure", ["absent", "changed"])
@session_python
def test_post_quantum_verifier_must_be_present_and_pinned(record, failure, tmp_path, monkeypatch):
    for source in session._CHECKER.parent.glob("*.py"):
        (tmp_path / source.name).write_bytes(source.read_bytes())
    monkeypatch.setattr(session, "_CHECKER", tmp_path / session._CHECKER.name)
    record.accept()
    companion = tmp_path / "slh_dsa.py"
    if failure == "absent":
        companion.unlink()
    else:
        companion.write_bytes(companion.read_bytes() + b"#")
    record.refuse("DEPENDENCY", code=2)


def test_published_witness_enrollment_verifies():
    """The shipped pins accept the published certificate and refuse a changed one."""
    checker = session._load_checker()
    trust = checker.PUBLIC_TRUST
    epoch = checker.pq_policy(trust)
    assert (epoch["first_row"], epoch["enrollment_file"]) == (97, ENROLLMENT)
    # Row 96 of the public chain: the last row signed with Ed25519 alone.
    assert epoch["predecessor"] == "f3316d40a0d1613ade82ae8ffbfa01a03db0d0e800d8dee827e6fe12129e5bfb"
    files = {name: (SIGNED / name).read_bytes() for name in ("ROOT-KEY.md", ENROLLMENT)}

    def enroll():
        root = checker.root_key(files.__getitem__, trust)
        return checker.pq_enrollment(files.__getitem__, trust, epoch, root,
                                     session._backend(checker.DependencyUnavailable), checker.pq_backend())

    root_key, witness_key = enroll()
    assert root_key.hex() == epoch["root_public_key_hex"] != witness_key.hex()
    files[ENROLLMENT] += b" "
    with pytest.raises(checker.Invalid, match="^ROW_EDITED$"):
        enroll()


def test_post_quantum_verifier_refuses_changed_inputs():
    checker = session._load_checker()
    verify = checker.pq_backend()
    data = json.loads((FIXTURES / "two-signature-session.json").read_bytes())
    row = data["rows"][-1]
    certificate = json.loads(data["public"][data["trust"]["pq_epoch"]["enrollment_file"]])
    good = [bytes.fromhex(certificate["child_pq_public_key_hex"]), row["this_hash"].encode(),
            base64.b64decode(row["signature_envelope"]["pq"]["value"])]
    assert verify(*good) is True
    for position in range(3):
        for bad in (bytes([good[position][0] ^ 1]) + good[position][1:], good[position][:-1], None):
            changed = deepcopy(good)
            changed[position] = bad
            assert verify(*changed) is False
