import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from telos_receipt import session

FIXTURES = Path(__file__).parent / "fixtures"
TRANSITION = json.loads((FIXTURES / "two-transition-session.json").read_text(encoding="utf-8"))
TWO_SIGNATURE = json.loads((FIXTURES / "two-signature-session.json").read_text(encoding="utf-8"))
SAMPLE_HEADER = (FIXTURES / "signed-session" / "tes-signed-sample.txt").read_bytes().splitlines()[:3]
ENROLLMENT_NAME = "trust/slh-dsa/witness-enrollment.json"
OTHER_BUNDLE = "e" * 64


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def raw_hex(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def flip_first(value):
    raw = bytearray(base64.b64decode(value))
    raw[0] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode()


def respell(value):
    respelled = value[:-3] + chr(ord(value[-3]) + 1) + value[-2:]
    assert base64.b64decode(respelled) == base64.b64decode(value) and respelled != value
    return respelled


@pytest.fixture(scope="module")
def keys():
    return Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


class World:
    def __init__(self, keys):
        self.checker = session._load_checker()
        self.root, self.witness = keys
        self.root_hex, self.witness_hex = raw_hex(self.root), raw_hex(self.witness)
        self.root_fp, self.witness_fp = sha(bytes.fromhex(self.root_hex)), sha(bytes.fromhex(self.witness_hex))
        self.payload = json.loads(TRANSITION["plain_session"])
        self.successor = self.payload["anchor"]
        self.predecessor = "7" * 64
        self.attested = True
        self.chain_head = None
        self.pq_epoch = None
        self.v1 = None
        self.pretty_extension = False
        self.forged_receipt_digest = None
        self.second_decision = None
        self.files_hook = self.trust_hook = self.sealed_hook = self.receipt_hook = self.wire_hook = None
        self.built = None
        self.h15, self.h18, self.h19 = "15" * 32, "18" * 32, "19" * 32
        self.r15 = {"this_hash": self.h15, "child_public_key_sha256": self.witness_fp, "status": "active",
                    "purpose": "witness_signing", "key_role": "witness", "scope_id": "scope:telos-commissioning-chain",
                    "signature_envelope": self.envelope(self.root, self.root_fp, self.h15)}
        self.r18 = {"this_hash": self.h18}
        self.r19 = {"this_hash": self.h19, "parent_hash": self.h18, "purpose_row_hash": self.h18,
                    "purpose_sha256": self.predecessor, "signature_envelope": {"public_key_raw_hex": self.witness_hex}}
        child = {k: v for k, v in copy.deepcopy(TWO_SIGNATURE["rows"][2]).items()
                 if k not in ("pq_key_id", "child_pq_key_id", "child_pq_public_key_hex")}
        child.update(schema_version="telos.lineage.child_key_event/0.1", root_key_id="sha256:" + self.root_fp)
        amendment = copy.deepcopy(TRANSITION["rows"][0])
        amendment.update(addendum_sha256=self.successor, public_fingerprint=self.witness_fp)
        self.rows = [
            {"event_type": "deployer_enrollment", "sequence": 20, "enrollment_record_sha256": "d" * 64},
            child,
            amendment,
            self.session_row(23, OTHER_BUNDLE, "2026-12-20T09:10:00Z"),
            self.session_row(24, None, "2026-12-20T09:20:00Z"),
            self.decision_row(25, "2026-12-20T09:30:00Z", "2026-12-20T09:25:00Z", "approve"),
        ]

    def envelope(self, key, fingerprint, this_hash):
        return {"algorithm": "ed25519", "covers": self.checker.COVERS, "signer_key_id": "sha256:" + fingerprint,
                "value": base64.b64encode(key.sign(this_hash.encode("ascii"))).decode()}

    def session_row(self, number, bundle, stamp):
        return {"schema_version": "telos.lineage.session_attestation/0.1", "event_type": "session_bundle_attestation",
                "scope_id": "scope:telos-commissioning-chain", "row": number, "timestamp": stamp,
                "bundle_schema": self.payload["schema"], "bundle_sha256": bundle, "pa_hash": self.successor,
                "purpose_row_hash": None, "human_approval": None, "authorization": "automated_witness_attestation"}

    def decision_row(self, number, stamp, decided, decision):
        receipt = copy.deepcopy(TRANSITION["rows"][4]["chamber_receipt"])
        receipt.update(rp_id=TRANSITION["rows"][0]["maker_evidence"]["authorization_receipt"]["rp_id"],
                       verified_at_utc=decided, command_id="cmd_00000000000000%02d" % number)
        return {"schema_version": self.checker.DECISION_SCHEMA, "event_type": self.checker.DECISION_EVENT,
                "scope_id": "scope:telos-commissioning-chain", "authorization": "human_passkey_via_chamber",
                "row": number, "timestamp": stamp, "reading_row_hash": None, "decision": decision,
                "command_id": receipt["command_id"], "decided_at": decided, "chamber_receipt": receipt}

    @property
    def amendment(self):
        return self.rows[2]

    @property
    def decision(self):
        return self.rows[5]

    def raw(self):
        return json.dumps(self.payload, separators=(",", ":"), ensure_ascii=False).encode()

    def seal_decision(self, row, reading):
        c = self.checker
        if row["reading_row_hash"] is None:
            row["reading_row_hash"] = reading
        receipt = row["chamber_receipt"]
        receipt["payload_canonical_json_sha256"] = c.decision_canonical_sha256(
            {key: row[key] for key in ("reading_row_hash", "decision")})
        if self.receipt_hook:
            self.receipt_hook(self, row, receipt)
        receipt["receipt_sha256"] = self.forged_receipt_digest or c.decision_canonical_sha256(
            {key: value for key, value in receipt.items() if key != "receipt_sha256"})
        row.setdefault("chamber_receipt_sha256", receipt["receipt_sha256"])

    def seal(self):
        c = self.checker
        rows = self.rows + ([self.second_decision] if self.second_decision else [])
        parent = self.h19 if self.chain_head is None else self.chain_head
        purpose = self.h18
        for number, row in enumerate(rows, 20):
            row["parent_hash"] = parent
            if row["event_type"] == "session_bundle_attestation":
                if row["purpose_row_hash"] is None:
                    row["purpose_row_hash"] = purpose
                if row["bundle_sha256"] is None:
                    row["bundle_sha256"] = sha(self.raw())
            if c.is_decision(row):
                self.seal_decision(row, self.rows[4]["this_hash"])
            if c.is_amendment_event(row["event_type"]):
                row["this_hash"] = c.digest_amendment(row)
                row["signature_envelope"] = {"alg": "Ed25519", "public_key_raw_hex": self.witness_hex,
                                             "signature_hex": self.witness.sign(row["this_hash"].encode()).hex(),
                                             "signed_message": "this_hash_ascii"}
                purpose = row["this_hash"]
            else:
                row["this_hash"] = c.digest_row(row)
                if row["event_type"] == "child_key_issue":
                    row["signature_envelope"] = self.envelope(self.root, self.root_fp, row["this_hash"])
                elif row["event_type"] != "deployer_enrollment":
                    row["signature_envelope"] = self.envelope(self.witness, self.witness_fp, row["this_hash"])
            parent = row["this_hash"]
        if self.sealed_hook:
            self.sealed_hook(self)
        return rows

    def files(self):
        published = {
            "entries/commissioning/15.json": json.dumps({"row_hash": self.h15, "canonical": self.r15}).encode(),
            "entries/commissioning/18.json": json.dumps({"row_hash": self.h18, "canonical": self.r18}).encode(),
            "entries/commissioning/19.json": json.dumps({"row_hash": self.h19, "canonical": self.r19}).encode(),
            "ROOT-KEY.md": ("# Root key\n\nPublic key (raw, hex): " + self.root_hex + "\n").encode(),
        }
        if self.files_hook:
            self.files_hook(self, published)
        return published

    def trust(self, published):
        amendment = self.amendment
        trust = {
            "files": {name: sha(raw) for name, raw in published.items()},
            "root_fp": self.root_fp, "witness_fp": self.witness_fp, "head": self.h19, "purpose": self.h18,
            "enrollment": self.h15, "decision_credential": TRANSITION["trust"]["decision_credential"],
            "transitions": [{"label": "TLink 020", "predecessor_pa": self.predecessor, "successor_pa": self.successor,
                             "body_sha256": TRANSITION["rows"][0]["source_candidate_sha256"],
                             "row_hash": amendment["this_hash"]}],
        }
        if self.pq_epoch is not None:
            trust["files"][ENROLLMENT_NAME] = "c" * 64
            trust["pq_epoch"] = {"chain_scope": "scope:telos-commissioning-chain", "first_row": 97,
                                 "predecessor": "c" * 64, "root_public_key_hex": "b" * 64,
                                 "enrollment_file": ENROLLMENT_NAME, **self.pq_epoch}
        if self.trust_hook:
            self.trust_hook(self, trust)
        return trust

    def wire(self, rows):
        c = self.checker
        raw = self.raw()
        head = [b"TES-SESSION-BUNDLE/2" if self.attested else b"TES-SESSION-BUNDLE/1",
                b"sha256:" + sha(raw).encode(), base64.b64encode(raw)]
        if not self.attested:
            return b"\n".join([*head, b""])
        extension = (json.dumps(rows, indent=2, sort_keys=True).encode() if self.pretty_extension
                     else c.packed(rows))
        wire = b"\n".join([*head, base64.b64encode(c.packed(self.rows[4])), base64.b64encode(extension), b""])
        return self.wire_hook(wire) if self.wire_hook else wire

    def build(self):
        if self.built is None:
            rows = self.seal()
            published = self.files()
            self.built = self.wire(rows), published, self.trust(published)
        return self.built

    def check(self, wire=None):
        built, published, trust = self.build()
        wire = built if wire is None else wire
        c = self.checker
        return c.verify_bytes(wire, read_public=published.__getitem__, trust=trust, verify_v1=self.v1,
                              dependency=lambda: session._backend(c.DependencyUnavailable))


def reason_of(lines):
    return next((line[8:] for line in lines if line.startswith("REASON: ")), None)


def accepted(world):
    rc, lines = world.check()
    passes = ["PASS: " + label for label in world.checker.LABELS]
    if world.attested:
        assert (rc, reason_of(lines)) == (0, None), lines
        assert [line for line in lines if line.startswith(("PASS: ", "FAIL: "))] == passes
    else:
        assert (rc, reason_of(lines), lines[-4:-1]) == (3, None, ["NOT ATTESTED", "ORIGIN UNAUTHENTICATED",
                                                                   world.checker.SCOPE]), lines


def refused(world, reason):
    rc, lines = world.check()
    assert (rc, reason_of(lines)) == (1, reason), lines
    assert not any(line.startswith("PASS: " + world.checker.LABELS[5]) for line in lines)


def edit(index, **changes):
    return lambda w: w.rows[index].update(changes)


def command_id(value):
    def apply(w):
        w.decision["command_id"] = value
        w.decision["chamber_receipt"]["command_id"] = value
    return apply


def self_loop(w):
    w.predecessor = w.r19["purpose_sha256"] = w.successor


def sealed(change):
    def apply(w):
        w.sealed_hook = lambda world: change(world)
    return apply


def receipt(**changes):
    def apply(w):
        w.receipt_hook = lambda world, row, body: body.update(changes) if row is world.decision else None
    return apply


def named_envelope(**changes):
    return sealed(lambda w: w.rows[4]["signature_envelope"].update(changes))


def published_file(name, make):
    def apply(w):
        def hook(world, published):
            published[name] = make(world, json.loads(published[name]))
        w.files_hook = hook
    return apply


def trust_edit(change):
    def apply(w):
        w.trust_hook = lambda world, trust: change(world, trust)
    return apply


def wire_edit(change):
    def apply(w):
        w.wire_hook = change
    return apply


def payload_anchor(w):
    w.payload["anchor"] = "9" * 64


def evidence(**changes):
    return lambda w: w.amendment["maker_evidence"]["consumer_verify"].update(changes)


def unattested(required):
    def apply(w):
        w.attested = False
        w.pq_epoch = {"required_head": {"row": 25, "digest": "a" * 64}} if required else {}
    return apply


def required_head(beyond):
    def apply(w):
        w.pq_epoch = {}

        def hook(world, trust):
            terminal = world.decision["this_hash"]
            trust["pq_epoch"]["required_head"] = {"row": 26 if beyond else 25, "digest": terminal}
        w.trust_hook = hook
    return apply


def bare_coverage(bare):
    def apply(w):
        real = w.checker.v1_backend()

        def v1(wire):
            rc, lines = real(wire)
            assert rc == 3 and lines[1].startswith(w.checker.COVERAGE_INCOMPLETE)
            return rc, [lines[0], w.checker.COVERAGE_INCOMPLETE] + lines[2:] if bare else lines
        w.v1 = v1
    return apply


def second_decision(same_reading):
    def apply(w):
        row = w.decision_row(26, "2026-12-20T09:40:00Z", "2026-12-20T09:35:00Z", "decline")
        row["reading_row_hash"] = None if same_reading else "pending-23"
        w.second_decision = row
        original = w.seal_decision

        def seal_decision(row, reading):
            if row["reading_row_hash"] == "pending-23":
                row["reading_row_hash"] = w.rows[3]["this_hash"]
            original(row, reading)
        w.seal_decision = seal_decision
    return apply


def root_fingerprint_elsewhere(w):
    w.r15["signature_envelope"]["signer_key_id"] = "sha256:" + "0" * 64
    trust_edit(lambda world, trust: trust.update(root_fp="0" * 64))(w)


def root_signature_flipped(w):
    w.r15["signature_envelope"]["value"] = flip_first(w.r15["signature_envelope"]["value"])


def nan_in_row_18(world, obj):
    return json.dumps(obj).replace('"canonical": {', '"canonical": {"x": NaN, ', 1).encode()


def stale_decision_time(w):
    w.decision["timestamp"] = "2026-12-20T09:22:00Z"


CASES = {
    "M18-signer-key-id": ("KEY_MISMATCH", named_envelope(signer_key_id="sha256:" + "0" * 64)),
    "M38-purpose-row-hash": ("FORMAT", edit(3, purpose_row_hash="0" * 64)),
    "M60-row-18-outer-hash": ("FORMAT", published_file("entries/commissioning/18.json",
                                                       lambda w, obj: json.dumps({**obj, "row_hash": "0" * 64}).encode())),
    "M69-root-fingerprint": ("KEY_MISMATCH", root_fingerprint_elsewhere),
    "M80-payload-anchor": ("HEAD_MISMATCH", payload_anchor),
    "M82-link-edited": ("ROW_EDITED", sealed(lambda w: w.rows[0].update(enrollment_record_sha256="f" * 64))),
    "M84-bundle-replayed": ("DUPLICATE_ROW", edit(3, bundle_sha256=None)),
    "M87-row-20-parent": ("HEAD_MISMATCH", lambda w: setattr(w, "chain_head", "0" * 64)),
    "M88-timestamp-rollback": ("TIMESTAMP_ROLLBACK", edit(4, timestamp="2026-12-20T09:05:00Z")),
    "M89-witness-signature": ("SIGNATURE_INVALID", sealed(
        lambda w: w.rows[4]["signature_envelope"].update(value=flip_first(w.rows[4]["signature_envelope"]["value"])))),
    "M90-root-signature": ("SIGNATURE_INVALID", root_signature_flipped),
    "M22-transition-self-loop": ("FORMAT", self_loop),
    "M29-receipt-json-type": ("DECISION_RECEIPT_FIELDS", receipt(verified=1, cross_origin=0)),
    "M30-amendment-extra-field": ("FORMAT", lambda w: w.amendment.update(extra_field="injected")),
    "M31-amendment-addendum": ("HEAD_MISMATCH", lambda w: w.amendment.update(addendum_sha256="0" * 64)),
    "M32-amendment-fingerprint": ("KEY_MISMATCH", lambda w: w.amendment.update(public_fingerprint="0" * 64)),
    "M33-consumer-accepted-text": ("FORMAT", evidence(accepted="yes")),
    "M34-amendment-before-approval": ("FORMAT", lambda w: w.amendment.update(timestamp="2026-12-20T08:59:59Z")),
    "M43-decision-extra-field": ("DECISION_FIELDS", edit(5, extra_field="injected")),
    "M44-command-id-suffix": ("DECISION_FIELDS", command_id("cmd_0000000000000025_TRAILING")),
    "M46-receipt-extra-field": ("DECISION_RECEIPT_FIELDS", receipt(extra_rcpt_field=1)),
    "M47-receipt-credential": ("DECISION_CREDENTIAL", receipt(credential_id_hash="0" * 64)),
    "M49-receipt-digest": ("DECISION_RECEIPT_DIGEST", lambda w: setattr(w, "forged_receipt_digest", "9" * 64)),
    "M50-receipt-link": ("DECISION_RECEIPT_LINK", edit(5, chamber_receipt_sha256="0" * 64)),
    "M51-receipt-payload": ("DECISION_PAYLOAD", lambda w: setattr(
        w, "receipt_hook", lambda world, row, body: body.update(payload_canonical_json_sha256="0" * 64))),
    "M52-decided-after-row": ("DECISION_TIME_ORDER", stale_decision_time),
    "M53-receipt-expired": ("DECISION_RECEIPT_EXPIRED", receipt(expires_at_utc="2026-12-20T09:25:00Z")),
    "M11-uppercase-hex": ("FORMAT", edit(0, enrollment_record_sha256="A" * 64)),
    "M12-hex-suffix": ("FORMAT", edit(0, enrollment_record_sha256="a" * 64 + "TRAILING")),
    "M14-nan-in-row-18": ("FORMAT", published_file("entries/commissioning/18.json", nan_in_row_18)),
    "M15-respelled-signature": ("FORMAT", sealed(
        lambda w: w.rows[4]["signature_envelope"].update(value=respell(w.rows[4]["signature_envelope"]["value"])))),
    "M16-envelope-extra-key": ("FORMAT", named_envelope(extra_key="injected")),
    "M17-envelope-covers": ("FORMAT", named_envelope(covers="WRONG_COVERS_STRING")),
    "M35-row-extra-field": ("FORMAT", edit(3, extra_field="injected")),
    "M36-human-approval": ("FORMAT", edit(3, human_approval="FORGED_HUMAN_APPROVAL")),
    "M39-enrollment-extra-field": ("FORMAT", edit(0, extra=1)),
    "M41-child-link-extra-field": ("FORMAT", edit(1, extra_field="injected")),
    "M42-child-key-id": ("FORMAT", edit(1, child_key_id="sha256:" + "0" * 64)),
    "M74-bytes-after-last-newline": ("TRUNCATED", wire_edit(lambda wire: wire + b"TRAILING_GARBAGE_NO_NEWLINE")),
    "M75-extra-lines": ("FORMAT", wire_edit(lambda wire: wire + b"EXTRA_LINE_1\nEXTRA_LINE_2\n")),
    "M79-extension-not-canonical": ("FORMAT", lambda w: setattr(w, "pretty_extension", True)),
}

TWINNED = {
    "M78-unattested-under-required-head": ("PQ_TRUNCATED", unattested),
    "M85-required-head-beyond-chain": ("PQ_TRUNCATED", required_head),
    "M54-second-decision-same-reading": ("DECISION_DUPLICATE", second_decision),
    "M57-coverage-gap-unnamed": ("FORMAT", bare_coverage),
}


def test_the_good_record_passes(keys):
    world = World(keys)
    accepted(world)
    rc, lines = world.check()
    assert any(line.startswith("DECISION approve ON SESSION ROW " + world.rows[4]["this_hash"]) for line in lines)
    assert [row["event_type"] for row in world.rows] == [
        "deployer_enrollment", "child_key_issue", "vale_tlink_020_pa_amendment", "session_bundle_attestation",
        "session_bundle_attestation", "session_reading_decision"]


@pytest.mark.parametrize("case", CASES)
def test_one_change_is_refused_beside_the_good_record(keys, case):
    reason, change = CASES[case]
    accepted(World(keys))
    world = World(keys)
    change(world)
    refused(world, reason)


@pytest.mark.parametrize("case", TWINNED)
def test_one_change_is_refused_beside_its_twin(keys, case):
    reason, change = TWINNED[case]
    twin = World(keys)
    change(False)(twin)
    accepted(twin)
    world = World(keys)
    change(True)(world)
    refused(world, reason)


def padded(keys, length):
    world = World(keys)
    world.rows[1]["authority_source"] = "x" * length
    return world


def largest(keys, size):
    length = 1
    while True:
        wire = padded(keys, length).build()[0]
        if len(wire) == size:
            return padded(keys, length)
        length = length + max(1, (size - len(wire)) * 3 // 4) if len(wire) < size else length - 1


def test_a_record_of_the_largest_allowed_size_passes(keys):
    world = largest(keys, session._load_checker().MAX_WIRE)
    wire = world.build()[0]
    assert len(wire) == world.checker.MAX_WIRE
    accepted(world)
    over = largest(keys, world.checker.MAX_WIRE + 4)
    assert len(over.build()[0]) == world.checker.MAX_WIRE + 4
    rc, lines = over.check()
    assert (rc, lines[0]) == (2, "UNAVAILABLE: INPUT SIZE")


class PQRecord:
    def __init__(self):
        self.checker = session._load_checker()
        self.rows, self.trust = copy.deepcopy(TWO_SIGNATURE["rows"]), copy.deepcopy(TWO_SIGNATURE["trust"])
        self.public = {name: text.encode() for name, text in TWO_SIGNATURE["public"].items()}

    def check(self):
        c = self.checker
        wire = b"\n".join([*SAMPLE_HEADER, base64.b64encode(c.packed(self.rows[-1])),
                           base64.b64encode(c.packed(self.rows)), b""])
        return c.verify_bytes(wire, read_public=self.public.__getitem__, trust=self.trust,
                              dependency=lambda: session._backend(c.DependencyUnavailable))


def pq_child_key_id(record):
    record.rows[2]["child_pq_key_id"] = "sha256:" + "0" * 64


def pq_roles_collapse(record):
    cert = json.loads(record.public[record.trust["pq_epoch"]["enrollment_file"]])
    record.trust["pq_epoch"]["root_public_key_hex"] = cert["child_pq_public_key_hex"]


PQ_CASES = {
    "M64-child-pq-key-id": ("PQ_UNKNOWN_ID", pq_child_key_id),
    "M71-pq-root-is-witness": ("PQ_ROLE", pq_roles_collapse),
}


@pytest.mark.parametrize("case", PQ_CASES)
def test_two_signature_change_is_refused_beside_the_good_record(case):
    reason, change = PQ_CASES[case]
    rc, lines = PQRecord().check()
    assert (rc, reason_of(lines)) == (0, None), lines
    record = PQRecord()
    change(record)
    rc, lines = record.check()
    assert (rc, reason_of(lines)) == (1, reason), lines
