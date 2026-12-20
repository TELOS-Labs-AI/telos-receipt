#!/usr/bin/env python3
"""Offline session-record checker source. Python 3.11+, cryptography 48.0.1.

No server, exporter, signer, key loader or ceremony-kit imports. The companion
verify_bundle.py supplies v1's unchanged closed payload checks. Public-file
pins refer to the immutable ZIP named in the approved r5 packet, not live state.
No key custody, event completeness, trusted time or latest-head claim is made.
"""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

# Exact source copy: canon review d8b8442b050dc5dcddce6e4f88a434dce5a5986d5c4d47a534acf03481750f30.
LABELS = (
    "BUNDLE PAYLOAD MATCHES RECORDED DIGEST",
    "ATTESTATION NAMES THIS BUNDLE",
    "SUPPLIED ATTESTATION CHAIN ROWS RECOMPUTE",
    "CHAIN LINKS TO PUBLISHED ROW 19",
    "WITNESS SIGNATURES VERIFY UNDER ROW-15 KEY",
    "ROW 15 ROOT SIGNATURE VERIFIES UNDER SUPPLIED ROOT KEY",
)
ANSWER_LABEL = "ANSWER READINGS MATCH RECORDED ROWS"
ANSWER_PASS_LINE = "PASS: " + ANSWER_LABEL
ANSWER_REASONS = frozenset(("ANSWER_ROW", "ANSWER_LINK", "ANSWER_VALUE"))
LIMITS = ("A passing attestation check links this bundle's payload digest to the row-15-enrolled Witness key under the supplied root key. "
          "It does not establish trusted signing time, who operated the key, per-row human approval, complete event capture, or the truth "
          "or correctness of the recorded work. Any constitutive fidelity readings are recorded measurements, not proof that the work followed the declared specification.")
UI_ATTESTED = ("This download includes an automated TELOS Witness attestation naming its payload digest, with chain evidence for offline signature checking against the published Record of Trust. "
               "It records no per-row human approval and does not establish trusted signing time, complete event capture, who operated the key, or the correctness of any constitutive fidelity readings.")
UI_UNATTESTED = "Not signed: this check can't confirm where this copy came from. Its contents are internally consistent."
# Exact text: canon review session-checker-lines, 2026-11-11. The coverage line reports what the supplied public
# projection declares; it never infers that events were lost, and an unrecognised value is a failure, never "complete".
COVERAGE_INCOMPLETE = "COVERAGE INCOMPLETE; SUPPLIED PUBLIC PROJECTION HAS GAPS: "
COVERAGE_COMPLETE = "COVERAGE DECLARED_COMPLETE; SUPPLIED PUBLIC PROJECTION ONLY; COMPLETE EVENT CAPTURE NOT ESTABLISHED"
ORIGIN_ATTESTED = "PAYLOAD ORIGIN FIELD: unauthenticated; ATTESTATION: PAYLOAD DIGEST BOUND TO ROW-15 WITNESS KEY UNDER SUPPLIED ROOT KEY"
SCOPE = "SCOPE PUBLIC_PROJECTION_ONLY; NATIVE_RECEIPTS_NOT_VALIDATED"
DECISION_LINE = ("DECISION {decision} ON SESSION ROW {reading_row_hash}; CHAMBER RECEIPT {chamber_receipt_sha256}; "
                 "COMMAND {command_id}; RECEIPT VERIFIED AT {decided_at}")
DECISION_SCOPE = (
    "DECISION SCOPE: WITNESS-SIGNED ROW CARRYING A CHAMBER RECEIPT THAT REPORTS A PASSKEY APPROVAL BY CREDENTIAL "
    "{credential_id_hash}; THE PASSKEY ASSERTION ITSELF IS NOT VERIFIED BY THIS CHECKER; WHO HELD THE DEVICE IS NOT SHOWN; "
    "THE RECEIPT IS UNSIGNED BY THE CHAMBER AND ITS PROVENANCE RELIES ON THE OPERATOR'S TOKEN-GATED FETCH; "
    "AN UNSANDBOXED PROCESS RUNNING AS THE SAME UID CAN REACH THE DECISION SOCKET"
)
NO_DECISION_RECORDED = "NO DECISION FOR THIS SESSION ROW IN THE SUPPLIED PROOF"
MAX_WIRE = 4_000_000
MAX_PAYLOAD = 2_999_000
MAX_RESPONSE = 3_000_000
MAX_PUBLIC_FILE = 512_000
COVERS = "this_hash (ASCII bytes of the 64-character hex string)"
FIELDS = frozenset(("schema_version", "event_type", "scope_id", "parent_hash", "row", "timestamp", "bundle_schema",
                    "bundle_sha256", "pa_hash", "purpose_row_hash", "human_approval", "authorization", "signature_envelope", "this_hash"))
PAYLOAD_SCHEMAS = ("tes.page.session-bundle/1", "tes.page.session-bundle/2", "tes.page.session-bundle/3", "tes.page.session-bundle/4")
DECISION_SCHEMA = "telos.lineage.session_decision/0.1"
DECISION_EVENT = "session_reading_decision"
DECISION_FIELDS = frozenset(("schema_version", "event_type", "scope_id", "authorization", "row", "parent_hash",
                             "timestamp", "reading_row_hash", "decision", "command_id", "decided_at",
                             "chamber_receipt", "chamber_receipt_sha256", "this_hash", "signature_envelope"))
# The decision RP comes from the pinned amendment in force in the supplied chain.
DECISION_CREDENTIAL = "49e5bcf1da0ef8adf7ec4d31fca637516297f95c985fcc6660ef432cd404131b"
SESSION_LINES = {
    'complete': 'Session projection coverage: complete through the export cutoff',
    'incomplete': 'Session projection coverage: incomplete; required session records are missing.',
    'unavailable': 'Session projection coverage: unavailable.'}
V1_COMPANION_SHA256 = "010686fc5199b2f57cb30feaa8ecf7120a6905f5cdda3e063b533d8002a58ea7"
PUBLIC_TRUST = {
    "files": {
        "entries/commissioning/15.json": "a7a7e81b134cd5828693268e1b41d12f3df6db340f204b605c276077ad2fea70",
        "entries/commissioning/18.json": "1b69e65cb63dd1c0bf7afff11c99ac48b02b7071998f7b7d01d8888a5a424bbe",
        "entries/commissioning/19.json": "dbac091cb491a2df5f6e97283fbcff53d83309ed9b44ba6d718d1086b79fab8a",
        "ROOT-KEY.md": "fe656a4ee96098344fb48b3e1ae125d0af43ce1f8fb98bd450dbe094240450f5",
    },
    "root_fp": "d7fa85af712439c614fb25cdac293b783c0c0240ac79efb57f659c0f60bea8bb",
    "witness_fp": "12f4de3b7a839ce3c665deaff1922916fa39a52bbe239098662d440a283aaddf",
    "head": "1b5f5b48bb9eff758da07c74b69410b894e3d129a30e908ebe9cf9b24b1bd73a",
    "purpose": "a6f569c47cddae4a6306c4d6ee019d80a7bc566e67bf84a4c9df3b2a0ee5bc05",
    "enrollment": "9a16aec02aed9d035b4fedeadd5fa94b112e42051312883919423923f9473e9e",
    "decision_credential": DECISION_CREDENTIAL,
    # Ordered list of externally pinned human PA amendment rows. A pending entry has row_hash None and is not in force.
    "transitions": [
        {"label": "TLink 020",
         "predecessor_pa": "7b9c754e778023ebfdd3343d5aacf12845eadbbdc0eb79429ffb129e4dbde3e0",
         "successor_pa": "2601e2f10ad17d46d0b4f1d6e9991d057c3b005201f8fbecae7b96545280ec70",
         "body_sha256": "61027dfb18b49e71484d1a2d4e7a36cd3ae95392dc0f6dfc3a9a0c2a65a28a08",
         "row_hash": "df7d573a7e061763f23e7e6b60c695a53341247a639bcf0b8f2363ee5f22224d"},
        {"label": "TLink 022",
         "predecessor_pa": "2601e2f10ad17d46d0b4f1d6e9991d057c3b005201f8fbecae7b96545280ec70",
         "successor_pa": "2d8f98150a16ecf37db3d626b1148226396b899e0ed9a1235baebbb960a97200",
         "body_sha256": "ba1b94210fcf2a8987612e47888fa53f59403cb0ee76a1045f1bf9b2079aa403",
         "row_hash": "136d16b69154a3719f09e339a6d9ef86b523b2c7258ccb22d0c6fb3bcabc1246"},
    ],
}
# The amendment row's closed format (the reviewed ceremony format of the row 18 precedent). The signer keeps its own
# copy of these sets and of the predicate below; a parity test holds the two equal. What the predicate establishes
# from the row alone: the closed key sets and fixed values of the row and of the approval evidence it carries, and
# that row, evidence, receipt and action record name one action digest, one receipt id and one receipt digest. It
# does not verify the approval's passkey assertion, recompute the receipt digest, read the approved action, identify
# the approving credential or check the detached body signature: the row carries digests of those, not the material.
# Which row is the amendment is therefore decided by the external row-hash pin above, never by chain content.
AMENDMENT_FIELDS = frozenset(("action_sha256", "addendum_sha256", "agent_id", "authority_class", "authority_source",
                              "authorization_receipt_id", "authorization_receipt_sha256", "event_type", "maker_evidence",
                              "parent_hash", "public_fingerprint", "role", "signature_envelope", "signature_scope",
                              "signer", "source_candidate_sha256", "status", "this_hash", "timestamp", "tlink_type"))
AMENDMENT_FIXED = {"agent_id": "vale", "authority_class": "Class 4", "role": "Witness", "signer": "Origin Vale",
                   "status": "executed", "tlink_type": "PA_AMENDMENT"}
AMENDMENT_ENVELOPE = frozenset(("alg", "public_key_raw_hex", "signature_hex", "signed_message"))
AMENDMENT_022_EVENT = "vale_tlink_022_pa_amendment"
AMENDMENT_DUAL_SCHEMA = "telos.lineage.pa_amendment/0.2"
EVIDENCE_PROFILE = "telos.class4.chamber_authorization_evidence.v1"
EVIDENCE_FIELDS = frozenset(("profile", "action_sha256", "authorization_receipt", "consumer_verify", "suspended_action"))
RECEIPT_FIELDS = frozenset((
    "receipt_profile", "receipt_id", "authorization_receipt_id", "verified", "verifier_result", "authority_class",
    "command_id", "suspended_action_id", "payload_canonical_json_sha256", "payload_display_text_sha256",
    "telegram_context_id", "credential_id_hash", "candidate_credential_id", "public_key_cose_sha256", "assertion_id",
    "challenge_sha256", "authenticator_data_sha256", "client_data_json_sha256", "signature_sha256",
    "assertion_replay_key_sha256", "origin", "rp_id", "cross_origin", "sign_count", "verified_at_utc", "expires_at_utc",
    "decision_slug", "decision_block_sha256", "consumer_acceptance_status", "telegram_authority",
    "not_telegram_authority", "telos_mutated", "chain_appended", "ward_commissioned", "replay_protected",
    "user_presence_verified", "user_verification_verified", "authorization_receipt_emission_external_effect",
    "customer_facing_feature", "governance_runtime_mode", "escalation_type", "policy_verdict", "escalation_reason",
    "semantic_escalation_context", "operator_authority_gate", "receipt_sha256"))
SUSPENDED_FIELDS = frozenset((
    "suspended_action_id", "command_id", "agent_id", "tenant_id", "operator_scope", "tool", "target", "action",
    "payload_canonical_json_sha256", "policy_version", "policy_verdict", "risk_tier", "required_authority_class",
    "required_approval_count", "semantic_escalation_context", "agent_claimed_context", "status", "created_at_utc",
    "expires_at_utc", "nonce_sha256", "authorization_receipt_id", "execution_id", "audit_events", "approved_at_utc"))
RECEIPT_FIXED = {"receipt_profile": "telos.remote_class4.authorization.receipt.v1", "authority_class": 4,
                 "verified": True, "verifier_result": "ACCEPT_FOR_EXACT_PAYLOAD",
                 "consumer_acceptance_status": "ACCEPT_FOR_EXACT_PAYLOAD", "cross_origin": False,
                 "telegram_authority": False, "not_telegram_authority": True, "telegram_context_id": "",
                 "replay_protected": True, "user_presence_verified": True, "user_verification_verified": True,
                 "ward_commissioned": False, "authorization_receipt_emission_external_effect": False,
                 "assertion_id": ""}
RECEIPT_DIGESTS = ("payload_canonical_json_sha256", "challenge_sha256", "authenticator_data_sha256",
                   "client_data_json_sha256", "signature_sha256", "assertion_replay_key_sha256", "receipt_sha256")
DECISION_RECEIPT_FIELDS = RECEIPT_FIELDS - {
    "customer_facing_feature", "governance_runtime_mode", "escalation_type", "policy_verdict",
    "escalation_reason", "semantic_escalation_context", "operator_authority_gate",
}
DECISION_DIGESTS = (*RECEIPT_DIGESTS, "payload_display_text_sha256", "public_key_cose_sha256", "decision_block_sha256")
CONFIRMED_FIELDS = frozenset(("accepted", "verifier_result", "payload_canonical_json_sha256", "authorization_receipt_id"))


class Invalid(ValueError):
    """Fixed public cause code; never carry exception text or record contents."""
    def __init__(self, reason="FORMAT"):
        super().__init__(reason)
        self.reason = reason


class DependencyUnavailable(RuntimeError):
    pass


def need(condition, reason="FORMAT"):
    if not condition:
        raise Invalid(reason)


def hex64(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _pairs(pairs, duplicate_reason="FORMAT"):
    out = {}
    for key, value in pairs:
        need(key not in out, duplicate_reason)
        out[key] = value
    return out


def _constant(value):
    raise Invalid()


def parse(raw, duplicate_reason="FORMAT"):
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=lambda pairs: _pairs(pairs, duplicate_reason), parse_constant=_constant)


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest_row(row):
    # Adapted exclusion rule: shared/contract.py:43-52, SHA256
    # 0e48ea08ce0220a9ce0df8e26a72481c83b715268cc82e625e714d63e4298eef.
    # R5's explicit ASCII rule overrides the historical conditional escaping.
    return hashlib.sha256(packed({k: v for k, v in row.items() if k not in {"signature_envelope", "this_hash"}})).hexdigest()


def unbase64(line):
    raw = base64.b64decode(line, validate=True)
    need(base64.b64encode(raw) == line)
    return raw


def envelope_signature(env, fingerprint):
    # Root-envelope branch adapted from check_public.py:89-106, SHA256
    # d413a6e091b8975542af971f761febf2eff2abc2b79b373902fbd44ecba81dbe,
    # and shared/contract.py:78-86. R5 uses this envelope with a Witness key id.
    need(type(env) is dict and set(env) == {"algorithm", "covers", "signer_key_id", "value"})
    need(env["algorithm"] == "ed25519" and env["covers"] == COVERS)
    need(env["signer_key_id"] == "sha256:" + fingerprint, "KEY_MISMATCH")
    need(type(env["value"]) is str)
    raw = unbase64(env["value"].encode("ascii"))
    need(len(raw) == 64)
    return raw


def is_amendment_event(event):
    return type(event) is str and re.fullmatch(r"vale_tlink_0[0-9]{2}_pa_amendment", event) is not None


def transitions_of(trust):
    """Ordered tuple of active pinned amendments. Refuses both keys, out-of-order entries, broken PA links, or malformed pins."""
    need(type(trust) is dict)
    has_list, has_single = "transitions" in trust, "transition" in trust
    need(not (has_list and has_single))
    if has_list:
        raw_list = trust["transitions"]
        need(type(raw_list) is list)
    elif has_single:
        single = trust["transition"]
        raw_list = [] if single is None else [single]
    else:
        return ()
    active, prev_num, prev_succ, seen_pending = [], None, None, False
    seen_succ, seen_rows = set(), set()
    for pins in raw_list:
        need(type(pins) is dict and set(pins) == {"label", "predecessor_pa", "successor_pa", "body_sha256", "row_hash"})
        found = re.fullmatch(r"TLink (0[0-9]{2})", pins["label"]) if type(pins["label"]) is str else None
        need(found is not None and hex64(pins["predecessor_pa"]) and hex64(pins["successor_pa"])
             and pins["predecessor_pa"] != pins["successor_pa"])
        number = found.group(1)
        num = int(number)
        need(prev_num is None or num > prev_num)
        need(prev_succ is None or pins["predecessor_pa"] == prev_succ)
        need(pins["successor_pa"] not in seen_succ)
        seen_succ.add(pins["successor_pa"])
        prev_num, prev_succ = num, pins["successor_pa"]
        if pins["row_hash"] is None:
            need(pins["body_sha256"] is None or hex64(pins["body_sha256"]))
            seen_pending = True
            continue
        need(not seen_pending and hex64(pins["body_sha256"]) and hex64(pins["row_hash"]))
        need(pins["row_hash"] not in seen_rows)
        seen_rows.add(pins["row_hash"])
        body_field, signature_field = "tlink_" + number + "_final_body_sha256", "tlink_" + number + "_signature_sha256"
        active.append({**pins, "event_type": "vale_tlink_" + number + "_pa_amendment", "body_field": body_field,
                       "signature_field": signature_field, "fields": AMENDMENT_FIELDS | {body_field, signature_field}})
    return tuple(active)


def is_amendment(entry, transition):
    return transition is not None and type(entry) is dict and entry.get("event_type") == transition["event_type"]


def amendment_packed(value):
    # The ceremony format's canonical bytes: UTF-8, not ASCII-escaped. Session rows use packed() instead.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest_amendment(row):
    return hashlib.sha256(amendment_packed({k: v for k, v in row.items() if k not in {"signature_envelope", "this_hash"}})).hexdigest()


def amendment_moment(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is not None)
    return dt.datetime.fromisoformat(value[:-1] + "+00:00")


def amendment_signature(env, witness_fp):
    need(type(env) is dict and set(env) == {"alg", "public_key_raw_hex", "signature_hex", "signed_message"})
    need(env["alg"] == "Ed25519" and env["signed_message"] == "this_hash_ascii" and hex64(env["public_key_raw_hex"]))
    need(hashlib.sha256(bytes.fromhex(env["public_key_raw_hex"])).hexdigest() == witness_fp, "KEY_MISMATCH")
    need(type(env["signature_hex"]) is str and re.fullmatch(r"[0-9a-f]{128}", env["signature_hex"]) is not None)
    return bytes.fromhex(env["signature_hex"])


def _same(left, right):
    return amendment_packed(left) == amendment_packed(right)   # equal in value and JSON type: true is not 1


def _text(value):
    return type(value) is str and bool(value.strip()) and len(value) <= 4096



def _receipt_export_matches(raw_value, exported):
    """Check the chamber's payload export without importing signer or chamber code."""
    if type(exported) is not dict or set(exported) != {"sha256", "keys", "redacted"}:
        return False
    if exported["redacted"] is not True:
        return False
    encoded = json.dumps(raw_value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    expected_keys = sorted(raw_value) if isinstance(raw_value, dict) else None
    return _same(exported["sha256"], hashlib.sha256(encoded).hexdigest()) and _same(exported["keys"], expected_keys)


def amendment_shape(row, transition, trust):
    """Structure/binding only, like row_shape: no hash, signature or row-pin check. See the note above the field sets."""
    need(type(row) is dict and set(row) == transition["fields"])
    need(_same(row["event_type"], transition["event_type"]) and all(_same(row[k], v) for k, v in AMENDMENT_FIXED.items()))
    need(all(hex64(row[k]) for k in ("action_sha256", "addendum_sha256", "authorization_receipt_sha256", "parent_hash",
                                     "public_fingerprint", "source_candidate_sha256", "this_hash",
                                     transition["body_field"], transition["signature_field"])))
    need(all(_text(row[k]) for k in ("authority_source", "signature_scope", "authorization_receipt_id")))
    need(row["addendum_sha256"] == transition["successor_pa"]
         and row["source_candidate_sha256"] == row[transition["body_field"]] == transition["body_sha256"], "HEAD_MISMATCH")
    need(row["public_fingerprint"] == trust["witness_fp"], "KEY_MISMATCH")
    stamp = amendment_moment(row["timestamp"])
    amendment_signature(row["signature_envelope"], trust["witness_fp"])
    evidence = row["maker_evidence"]
    need(type(evidence) is dict and set(evidence) == EVIDENCE_FIELDS)
    receipt, action, confirmed = evidence["authorization_receipt"], evidence["suspended_action"], evidence["consumer_verify"]
    need(type(receipt) is dict and set(receipt) == RECEIPT_FIELDS and type(action) is dict
         and set(action) == SUSPENDED_FIELDS and type(confirmed) is dict)
    need(_same(evidence["profile"], EVIDENCE_PROFILE) and all(_same(receipt[k], v) for k, v in RECEIPT_FIXED.items()))
    need(all(hex64(receipt[k]) for k in RECEIPT_DIGESTS) and hex64(evidence["action_sha256"])
         and hex64(action["payload_canonical_json_sha256"]) and hex64(action["nonce_sha256"])
         and type(receipt["sign_count"]) is int and 0 <= receipt["sign_count"] < 2 ** 32
         and all(_text(receipt[k]) for k in ("receipt_id", "authorization_receipt_id", "command_id", "suspended_action_id")))
    events = action["audit_events"]
    need(row["action_sha256"] == evidence["action_sha256"] == receipt["payload_canonical_json_sha256"]
         == action["payload_canonical_json_sha256"]
         and row["authorization_receipt_id"] == receipt["authorization_receipt_id"] == receipt["receipt_id"]
         and _same(action["authorization_receipt_id"], receipt["authorization_receipt_id"])
         and row["authorization_receipt_sha256"] == receipt["receipt_sha256"]
         and _same(action["status"], "approved") and action["execution_id"] is None
         and _same(action["suspended_action_id"], receipt["suspended_action_id"])
         and _same(action["command_id"], receipt["command_id"])
         and _same(action["approved_at_utc"], receipt["verified_at_utc"])
         and _same(action["expires_at_utc"], receipt["expires_at_utc"])
         and type(events) is list and len(events) == 1 and type(events[0]) is dict
         and set(events[0]) == {"at_utc", "status", "updates"} and _same(events[0]["status"], "approved")
         and _same(events[0]["updates"], {"authorization_receipt_id": receipt["authorization_receipt_id"],
                                          "approved_at_utc": receipt["verified_at_utc"]})
         and CONFIRMED_FIELDS <= set(confirmed) and confirmed["accepted"] is True
         and all(k in receipt and (_receipt_export_matches(v, receipt[k])
                                 if k in ("action", "agent_claimed_context", "semantic_escalation_context", "escalation_reason")
                                 else _same(v, receipt[k])) for k, v in confirmed.items() if k != "accepted"))
    need(moment(receipt["verified_at_utc"]) <= stamp)


PURPOSE_ROW_MAX = 16 * 1024
_PURPOSE_ROW_PARENT = "6d8d36c59aae9c14558abe7e3572b2980ea6ede7935d58796d02eceb2c834e3b"


def verify_purpose_approval(raw, mounted_sha):
    """Accept only an active published trust-pin amendment row matching this mounted PA."""
    transitions = transitions_of(PUBLIC_TRUST)
    transition = next((item for item in transitions if item["successor_pa"] == mounted_sha), None)
    need(transition is not None, "MOUNT_MISMATCH")
    need(len(raw) <= PURPOSE_ROW_MAX, "ROW_SIZE")
    row = parse(raw)
    amendment_shape(row, transition, PUBLIC_TRUST)
    need(row["parent_hash"] == _PURPOSE_ROW_PARENT, "PARENT_MISMATCH")
    need(digest_amendment(row) == row["this_hash"], "ROW_DIGEST_MISMATCH")
    need(row["this_hash"] == transition["row_hash"], "ROW_PIN_MISMATCH")
    envelope = row["signature_envelope"]  # amendment_shape already checked its format and Witness pin
    verify = crypto_backend()
    need(verify(envelope["public_key_raw_hex"], bytes.fromhex(envelope["signature_hex"]),
                row["this_hash"].encode("ascii")), "SIGNATURE_INVALID")


def row_shape(row, trust, purposes=None):
    """A session row. `purposes` are the purpose rows it may bind; by default the published row 18 only."""
    need(type(row) is dict and set(row) == FIELDS)
    need(row["schema_version"] == "telos.lineage.session_attestation/0.1"
         and row["event_type"] == "session_bundle_attestation" and row["scope_id"] == "scope:telos-commissioning-chain"
         and row["bundle_schema"] in PAYLOAD_SCHEMAS and row["human_approval"] is None
         and row["authorization"] == "automated_witness_attestation")
    need(type(row["row"]) is int and row["row"] >= 20)
    need(all(hex64(row[k]) for k in ("parent_hash", "bundle_sha256", "pa_hash", "purpose_row_hash", "this_hash")))
    need(row["purpose_row_hash"] in ((trust["purpose"],) if purposes is None else purposes))
    moment(row["timestamp"])
    envelope_signature(row["signature_envelope"], trust["witness_fp"])


ENROLLMENT_EVENT = "deployer_enrollment"
CHILD_ISSUE_EVENT = "child_key_issue"
ENROLLMENT_FIELDS = frozenset(("event_type", "sequence", "enrollment_record_sha256", "parent_hash", "this_hash"))
CHILD_ISSUE_FIELDS = frozenset((
    "schema_version", "event_type", "timestamp", "effective_at", "parent_hash", "authority_class", "authority_source",
    "authorization_receipt_id", "authorization_receipt_sha256", "ceremony_id", "root_key_id", "root_algorithm",
    "root_public_enrollment_sha256", "child_key_id", "child_algorithm", "child_public_key_sha256", "key_role",
    "scope_id", "purpose", "valid_from", "valid_until", "certificate_hash", "certificate_root_signature_sha256",
    "link_type", "link_key_id", "status", "reason_code", "reason_digest", "projection_sequence", "this_hash",
    "signature_envelope",
))


def is_lineage_link(row):
    return type(row) is dict and row.get("event_type") in (ENROLLMENT_EVENT, CHILD_ISSUE_EVENT)


def _prefixed_sha256(value):
    return type(value) is str and value.startswith("sha256:") and hex64(value[7:])


def lineage_link_shape(row):
    """Check the producers' exact shape. The link carries no enrollment or issuance authority for Witness."""
    if row["event_type"] == ENROLLMENT_EVENT:
        need(set(row) == ENROLLMENT_FIELDS)
        need(type(row["sequence"]) is int and row["sequence"] > 0
             and all(hex64(row[k]) for k in ("enrollment_record_sha256", "parent_hash", "this_hash")))
        return

    need(set(row) == CHILD_ISSUE_FIELDS)
    need(row["schema_version"] == "telos.lineage.child_key_event/0.1" and row["event_type"] == CHILD_ISSUE_EVENT
         and row["authority_class"] == "Class 4" and row["root_algorithm"] == row["child_algorithm"] == "ed25519"
         and row["link_type"] == "predecessor" and row["status"] == "active")
    need(type(row["projection_sequence"]) is int and row["projection_sequence"] >= 0)
    need(all(hex64(row[k]) for k in ("parent_hash", "this_hash", "authorization_receipt_sha256",
                                    "root_public_enrollment_sha256", "child_public_key_sha256",
                                    "certificate_root_signature_sha256")))
    need(_prefixed_sha256(row["root_key_id"]) and _prefixed_sha256(row["certificate_hash"])
         and row["child_key_id"] == "sha256:" + row["child_public_key_sha256"])
    need(all(type(row[k]) is str and row[k].strip() for k in ("authority_source", "authorization_receipt_id",
                                                            "ceremony_id", "key_role", "scope_id", "purpose")))
    need(row["link_key_id"] is None or _prefixed_sha256(row["link_key_id"]))
    need(row["reason_code"] is None or type(row["reason_code"]) is str)
    need(row["reason_digest"] is None or _prefixed_sha256(row["reason_digest"]))
    for k in ("timestamp", "effective_at", "valid_from"):
        amendment_moment(row[k])
    if row["valid_until"] is not None:
        amendment_moment(row["valid_until"])
    envelope_signature(row["signature_envelope"], row["root_key_id"][7:])


def is_decision(row):
    return type(row) is dict and row.get("event_type") == DECISION_EVENT


def decision_canonical_sha256(value):
    return hashlib.sha256(packed(value) + b"\n").hexdigest()


def decision_shape(row, trust):
    need(type(row) is dict and set(row) == DECISION_FIELDS and row["schema_version"] == DECISION_SCHEMA
         and is_decision(row) and row["scope_id"] == "scope:telos-commissioning-chain"
         and row["authorization"] == "human_passkey_via_chamber" and row["decision"] in ("approve", "decline")
         and type(row["command_id"]) is str and re.fullmatch(r"cmd_[0-9a-f]{16}", row["command_id"]) is not None
         and type(row["row"]) is int and row["row"] >= 20
         and all(hex64(row[key]) for key in ("parent_hash", "reading_row_hash", "this_hash", "chamber_receipt_sha256")),
         "DECISION_FIELDS")
    moment(row["timestamp"])
    moment(row["decided_at"])
    decision_receipt_shape(row["chamber_receipt"])
    envelope_signature(row["signature_envelope"], trust["witness_fp"])


def decision_receipt_shape(receipt):
    need(type(receipt) is dict and set(receipt) == DECISION_RECEIPT_FIELDS, "DECISION_RECEIPT_FIELDS")
    need(all(hex64(receipt[key]) for key in DECISION_DIGESTS), "DECISION_RECEIPT_FIELDS")
    need(all(_text(receipt[key]) for key in ("receipt_id", "candidate_credential_id", "origin", "decision_slug"))
         and receipt["receipt_id"] == receipt["authorization_receipt_id"] and receipt["suspended_action_id"] is None
         and type(receipt["sign_count"]) is int and receipt["sign_count"] >= 0, "DECISION_RECEIPT_FIELDS")
    moment(receipt["verified_at_utc"])
    moment(receipt["expires_at_utc"])


def check_decision_receipt(row, trust, expected_rp):
    receipt = row["chamber_receipt"]
    credential = trust.get("decision_credential")
    need(hex64(credential) and receipt["credential_id_hash"] == credential, "DECISION_CREDENTIAL")
    need(all(_same(receipt[key], value) for key, value in RECEIPT_FIXED.items())
         and _text(expected_rp) and receipt["rp_id"] == expected_rp and receipt["telos_mutated"] is False
         and receipt["chain_appended"] is False, "DECISION_RECEIPT_FIELDS")
    body = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    need(decision_canonical_sha256(body) == receipt["receipt_sha256"], "DECISION_RECEIPT_DIGEST")
    need(receipt["receipt_sha256"] == row["chamber_receipt_sha256"], "DECISION_RECEIPT_LINK")
    payload = {key: row[key] for key in ("reading_row_hash", "decision")}
    need(decision_canonical_sha256(payload) == receipt["payload_canonical_json_sha256"], "DECISION_PAYLOAD")
    need(receipt["command_id"] == row["command_id"], "DECISION_COMMAND")
    need(receipt["verified_at_utc"] == row["decided_at"], "DECISION_TIME_BINDING")
    need(moment(row["decided_at"]) <= moment(row["timestamp"]), "DECISION_TIME_ORDER")
    need(moment(row["decided_at"]) < moment(receipt["expires_at_utc"]), "DECISION_RECEIPT_EXPIRED")


def check_decision_target(row, reading_hashes, decided_hashes):
    target = row["reading_row_hash"]
    need(target in reading_hashes, "DECISION_READING")
    need(target not in decided_hashes, "DECISION_DUPLICATE")
    decided_hashes.add(target)


def verify_decision_signature(entry, witness, fingerprint, verify_signature):
    signature = envelope_signature(entry["signature_envelope"], fingerprint)
    need(verify_signature(witness, signature, entry["this_hash"].encode("ascii")) is True, "SIGNATURE_INVALID")


def format_decision_lines(decisions):
    lines = []
    for entry in decisions:
        lines.append(DECISION_LINE.format_map(entry))
        lines.append(DECISION_SCOPE.format(credential_id_hash=entry["chamber_receipt"]["credential_id_hash"]))
    return lines


def named_session_in_extension(row, extension, *, structural=False):
    need(type(extension) is list)
    truncated = "FORMAT" if structural else "TRUNCATED"
    mismatch = "FORMAT" if structural else "HEAD_MISMATCH"
    need(bool(extension), truncated)
    # An incomplete proof is distinct from an inconsistent supplied head.
    terminal = extension[-1]
    if type(terminal) is dict and type(terminal.get("row")) is int:
        need(terminal["row"] >= row["row"], truncated)
    if is_decision(terminal):
        position = row["row"] - 20
        need(position < len(extension) - 1 and extension[position] == row, mismatch)
    else:
        need(terminal == row, mismatch)


def coverage_line(rc, v1_lines, schema=None):
    """The companion checker's own coverage line, repeated only when it agrees with its exit code. Unknown is never complete."""
    need(type(v1_lines) is list and all(type(line) is str for line in v1_lines))   # a short list is an IndexError, refused as FORMAT below
    line = v1_lines[1]
    if schema == 'tes.page.session-bundle/4':
        need(line == SESSION_LINES['complete'] if rc == 0 else line in (SESSION_LINES['incomplete'], SESSION_LINES['unavailable']))
        return line
    if rc == 0:
        need(line == COVERAGE_COMPLETE)
    else:
        need(line.startswith(COVERAGE_INCOMPLETE) and len(line) > len(COVERAGE_INCOMPLETE))   # rc is 3 here: the caller admits only 0 and 3
    return line


def moment(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value) is not None)
    return dt.datetime.fromisoformat(value[:-1] + "+00:00")


def validate_attestation_response(proof, digest, anchor, *, trust=None, shape_view=None):
    """Page structure/binding predicate. Recomputes the link-only row hashes.

    This predicate performs no signature verification. The page must additionally run
    the ruled offline-verifier adapter before installing or labelling v2. The
    caller retains exact frozen v1 if either stage refuses or is unavailable.
    """
    trust = PUBLIC_TRUST if trust is None else trust
    transitions = transitions_of(trust)
    need(type(proof) is dict and set(proof) == {"row", "chain"})
    need(len(packed(proof)) <= MAX_RESPONSE and hex64(digest) and hex64(anchor))
    row, extension = proof["row"], proof["chain"]
    # The named row is always a session row. Under pinned transitions it may bind row 18 or any active amendment;
    # the walk below then holds every row to the purpose and PA in force at that row.
    named = row if shape_view is None or type(row) is not dict else shape_view(row, row.get("row"))
    allowed_purposes = None if not transitions else (trust["purpose"],) + tuple(t["row_hash"] for t in transitions)
    row_shape(named, trust, allowed_purposes)
    need(row["bundle_sha256"] == digest and row["pa_hash"] == anchor)
    named_session_in_extension(row, extension, structural=True)
    parent, purpose, next_t = trust["head"], trust["purpose"], 0
    pa = None if not transitions else transitions[0]["predecessor_pa"]
    reading_hashes, decided_hashes = set(), set()
    for number, entry in enumerate(extension, 20):
        view = entry if shape_view is None else shape_view(entry, number)
        expected_t = transitions[next_t] if next_t < len(transitions) else None
        if is_amendment(entry, expected_t):
            # The amendment hash is checked by the offline verifier. Transitions must appear in order, at most once each.
            amendment_shape(view, expected_t, trust)
            need(entry["this_hash"] == expected_t["row_hash"] and entry["parent_hash"] == parent)
            purpose, pa = expected_t["row_hash"], expected_t["successor_pa"]
            next_t += 1
        elif is_lineage_link(entry):
            lineage_link_shape(view)
            need(entry["parent_hash"] == parent)
            if entry["event_type"] == ENROLLMENT_EVENT:
                need(entry["sequence"] == number)
            need(digest_row(entry) == entry["this_hash"])
        elif is_decision(entry):
            decision_shape(view, trust)
            check_decision_target(entry, reading_hashes, decided_hashes)
            need(entry["row"] == number and entry["parent_hash"] == parent)
        else:
            row_shape(view, trust, (purpose,))
            need(pa is None or entry["pa_hash"] == pa)
            need(entry["row"] == number and entry["parent_hash"] == parent)
            reading_hashes.add(entry["this_hash"])
        parent = entry["this_hash"]
    return proof


def pinned_file(read, name, trust):
    try:
        raw = read(name)
    except (KeyError, OSError) as exc:
        raise OSError() from exc
    need(type(raw) is bytes and len(raw) <= MAX_PUBLIC_FILE)
    need(hashlib.sha256(raw).hexdigest() == trust["files"][name], "ROW_EDITED")
    return raw


def published_row(read, number, trust):
    # Published rows are declared/redacted: never native-recompute their visible
    # canonical object. Exact approved file pins bind their displayed contents.
    obj = parse(pinned_file(read, "entries/commissioning/" + str(number) + ".json", trust))
    need(type(obj) is dict and type(obj.get("canonical")) is dict)
    need(obj["canonical"]["this_hash"] == obj["row_hash"])
    return obj["canonical"]


def crypto_backend():
    try:
        import cryptography
        if cryptography.__version__ != "48.0.1":
            raise DependencyUnavailable()
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise DependencyUnavailable() from None

    def verify(public_hex, signature, message):
        # Ported public-only predicate: shared/contract.py:64-71, same SHA above;
        # check_public.py:57-59 verifies the same message with the same primitive.
        try:
            if type(signature) is not bytes or len(signature) != 64 or type(message) is not bytes:
                return False
            public = bytes.fromhex(public_hex)
            if len(public) != 32:
                return False
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
    return verify


def v1_backend():
    # Only the fixed companion checker is loaded, never a file from the bundle
    # or public-record directory, server code, exporter or signer.
    path = Path(__file__).with_name("verify_bundle.py")
    try:
        companion = read_file(path, MAX_PUBLIC_FILE)
    except OSError:
        raise DependencyUnavailable() from None
    if hashlib.sha256(companion).hexdigest() != V1_COMPANION_SHA256:
        raise DependencyUnavailable()
    namespace = {"__name__": "tes_session_v1_checker"}
    exec(compile(companion, "verify_bundle.py", "exec"), namespace)
    return namespace["verify_bytes"]



ROW_VERSIONS = {
    "session_bundle_attestation": ("telos.lineage.session_attestation/0.1", "telos.lineage.session_attestation/0.2"),
    DECISION_EVENT: (DECISION_SCHEMA, "telos.lineage.session_decision/0.2"),
    CHILD_ISSUE_EVENT: ("telos.lineage.child_key_event/0.1", "telos.lineage.child_key_event/0.2"),
    ENROLLMENT_EVENT: (None, "telos.lineage.deployer_enrollment/0.2"),
    AMENDMENT_022_EVENT: (None, AMENDMENT_DUAL_SCHEMA),
}
PQ_COMPANION_SHA256 = "56db42ff7a8a58933d4c1e3d0810a0e10c4332b6d5057d98147ff68a33955b74"


def pq_backend():
    path = Path(__file__).resolve().with_name("slh_dsa.py")
    try:
        source = read_file(path, MAX_PUBLIC_FILE)
        if hashlib.sha256(source).hexdigest() != PQ_COMPANION_SHA256:
            raise DependencyUnavailable()
        namespace = {"__name__": "tes_session_slh_dsa"}
        exec(compile(source, str(path), "exec"), namespace)
        return namespace["verify"]
    except Exception as exc:
        # Loading the pinned companion can fail during module initialization.
        raise DependencyUnavailable() from exc


def pq_policy(trust):
    if "pq_epoch" not in trust:
        return None
    epoch = trust["pq_epoch"]
    fields = {"chain_scope", "first_row", "predecessor", "root_public_key_hex", "enrollment_file"}
    need(type(epoch) is dict and set(epoch) in (fields, fields | {"required_head"}), "PQ_TRANSITION")
    need(epoch["chain_scope"] == "scope:telos-commissioning-chain" and type(epoch["first_row"]) is int
         and epoch["first_row"] >= 20 and hex64(epoch["predecessor"]) and hex64(epoch["root_public_key_hex"]),
         "PQ_TRANSITION")
    name = epoch["enrollment_file"]
    need(type(name) is str and name in trust["files"] and name and not Path(name).is_absolute()
         and ".." not in Path(name).parts, "PQ_TRANSITION")
    if "required_head" in epoch:
        head = epoch["required_head"]
        need(type(head) is dict and set(head) == {"row", "digest"} and type(head["row"]) is int
             and head["row"] >= 20 and hex64(head["digest"]), "PQ_TRANSITION")
    return epoch


def check_pq_fields(row):
    env = row.get("signature_envelope")
    need(type(env) is dict and "pq" in env and "pq_key_id" in row, "PQ_MISSING")
    pq = env["pq"]
    need(type(pq) is dict and {"value", "key_id"} <= pq.keys(), "PQ_MISSING")
    base_env = AMENDMENT_ENVELOPE if is_amendment_event(row.get("event_type")) else {"algorithm", "covers", "signer_key_id", "value"}
    need(set(pq) == {"value", "key_id"} and not (env.keys() - (base_env | {"pq"})), "PQ_EXTRA")
    need(base_env <= env.keys(), "PQ_MISSING")
    need(_prefixed_sha256(row["pq_key_id"]) and _prefixed_sha256(pq["key_id"]), "PQ_UNKNOWN_ID")


def pq_signature(value):
    try:
        need(type(value) is str, "PQ_ENCODING")
        raw = base64.b64decode(value, validate=True)
    except (UnicodeError, ValueError) as exc:
        raise Invalid("PQ_ENCODING") from exc
    need(base64.b64encode(raw).decode("ascii") == value, "PQ_ENCODING")
    need(len(raw) == 7856, "PQ_LENGTH")
    return raw


def legacy_shape_view(row):
    """Check the shared Ed25519 row grammar using a view. Hash and verify the original row."""
    check_pq_fields(row)
    env = row["signature_envelope"]
    view = {k: v for k, v in row.items() if k != "pq_key_id"}
    view["signature_envelope"] = {k: v for k, v in env.items() if k != "pq"}
    event = row["event_type"]
    if event == ENROLLMENT_EVENT:
        del view["schema_version"], view["signature_envelope"]
    elif is_amendment_event(event):
        del view["schema_version"]
    else:
        view["schema_version"] = ROW_VERSIONS[event][0]
        if event == CHILD_ISSUE_EVENT:
            child = view.pop("child_pq_public_key_hex", None)
            child_id = view.pop("child_pq_key_id", None)
            need(hex64(child) and child_id == pq_key_id(bytes.fromhex(child)), "PQ_UNKNOWN_ID")
    return view


def pq_key_id(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def epoch_view(row, number, epoch):
    if epoch is None:
        return row
    need(type(row) is dict and type(number) is int)
    version = row.get("schema_version")
    event = row.get("event_type")
    historical_version, dual_version = ROW_VERSIONS.get(event, (None, None))
    if number < epoch["first_row"]:
        need(dual_version is None or version != dual_version, "PQ_TRANSITION")
        return row
    if version != dual_version or dual_version is None:
        historical = version == historical_version
        raise Invalid("PQ_DOWNGRADE" if historical else "PQ_VERSION")
    return legacy_shape_view(row)


def verify_pair(row, ed_key, pq_key, other_pq_key, check_ed, check_pq):
    env = row["signature_envelope"]
    expected = pq_key_id(pq_key)
    for key_id in (row["pq_key_id"], env["pq"]["key_id"]):
        need(key_id == expected, "PQ_ROLE" if key_id == pq_key_id(other_pq_key) else "PQ_UNKNOWN_ID")
    ed_env = {k: v for k, v in env.items() if k != "pq"}
    ed_fp = hashlib.sha256(bytes.fromhex(ed_key)).hexdigest()
    if is_amendment_event(row.get("event_type")):
        ed_signature = amendment_signature(ed_env, ed_fp)
        need(ed_env["public_key_raw_hex"] == ed_key, "KEY_MISMATCH")
    else:
        ed_signature = envelope_signature(ed_env, ed_fp)
    message = row["this_hash"].encode("ascii")
    ed_ok = check_ed(ed_key, ed_signature, message) is True
    pq_ok = check_pq(pq_key, message, pq_signature(env["pq"]["value"])) is True
    need(ed_ok and pq_ok, "PQ_SIGNATURE_INVALID" if ed_ok else "SIGNATURE_INVALID")


def root_key(read, trust):
    root_text = pinned_file(read, "ROOT-KEY.md", trust).decode("utf-8", "strict")
    matches = re.findall(r"Public key \(raw, hex\): ([0-9a-f]{64})", root_text)
    need(len(matches) == 1)
    root = matches[0]
    need(hashlib.sha256(bytes.fromhex(root)).hexdigest() == trust["root_fp"], "KEY_MISMATCH")
    return root


def pq_enrollment(read, trust, epoch, root, check_ed, check_pq):
    raw = pinned_file(read, epoch["enrollment_file"], trust)
    cert = parse(raw, "PQ_DUPLICATE")
    need(type(cert) is dict and cert.get("event_type") == CHILD_ISSUE_EVENT
         and cert.get("schema_version") == ROW_VERSIONS[CHILD_ISSUE_EVENT][1], "PQ_VERSION")
    lineage_link_shape(legacy_shape_view(cert))
    need(cert["root_key_id"] == "sha256:" + trust["root_fp"] and cert["child_public_key_sha256"] == trust["witness_fp"]
         and cert["scope_id"] == epoch["chain_scope"] and cert["key_role"] == "witness"
         and cert["purpose"] == "witness_signing", "PQ_ROLE")
    need(digest_row(cert) == cert["this_hash"], "ROW_EDITED")
    root_pq = bytes.fromhex(epoch["root_public_key_hex"])
    witness_pq = bytes.fromhex(cert["child_pq_public_key_hex"])
    need(witness_pq != root_pq and trust["witness_fp"] != trust["root_fp"], "PQ_ROLE")
    verify_pair(cert, root, root_pq, witness_pq, check_ed, check_pq)
    return root_pq, witness_pq


def verify_bytes(wire, *, read_public=None, verify_signature=None, verify_v1=None, dependency=None, trust=None):
    """Check supplied bytes; injectable pure boundaries support synthetic oracles.

    CLI always uses pinned production trust and dependency version enforcement.
    No successful label is emitted for an unperformed dependent check.
    """
    trust = PUBLIC_TRUST if trust is None else trust
    lines, step, answer_failed = [], 0, False
    finish = lambda rc: (rc, lines + [LIMITS])
    try:
        if type(wire) is not bytes or len(wire) > MAX_WIRE:
            lines.append("UNAVAILABLE: INPUT SIZE")
            return finish(2)
        parts = wire.split(b"\n")
        need(parts[0] in (b"TES-SESSION-BUNDLE/1", b"TES-SESSION-BUNDLE/2"))
        attested = parts[0] == b"TES-SESSION-BUNDLE/2"
        need(parts[-1] == b"", "TRUNCATED")
        expected = 6 if attested else 4
        need(len(parts) >= expected, "TRUNCATED")
        need(len(parts) == expected)
        need(re.fullmatch(b"sha256:[0-9a-f]{64}", parts[1]) is not None)
        raw = unbase64(parts[2]); need(len(raw) <= MAX_PAYLOAD)
        need(hashlib.sha256(raw).hexdigest().encode("ascii") == parts[1][7:], "ROW_EDITED")
        v1 = b"TES-SESSION-BUNDLE/1\n" + parts[1] + b"\n" + parts[2] + b"\n"
        verify_v1 = v1_backend() if verify_v1 is None else verify_v1
        rc, v1_lines = verify_v1(v1)
        if rc == 1 and type(v1_lines) is list:
            for item in v1_lines:
                if type(item) is str and item.startswith("REASON ") and item[7:] in ANSWER_REASONS:
                    answer_failed = True
                    raise Invalid(item[7:])
        need(type(rc) is int and rc in (0, 3))
        payload = parse(raw)
        coverage = coverage_line(rc, v1_lines, payload.get('schema'))
        lines.extend(("PASS: " + LABELS[0], coverage))
        if payload.get('schema') == 'tes.page.session-bundle/4':
            lines.extend(line for line in v1_lines if line.startswith(('MEMBER ', 'GAPS ', 'TOOL ')) or line == ANSWER_PASS_LINE)
        epoch = pq_policy(trust)
        if not attested:
            need(epoch is None or "required_head" not in epoch, "PQ_TRUNCATED")
            lines.extend(("NOT ATTESTED", "ORIGIN UNAUTHENTICATED", SCOPE))
            return finish(3)

        step = 1
        row_raw, extension_raw = unbase64(parts[3]), unbase64(parts[4])
        need(len(row_raw) + len(extension_raw) <= MAX_RESPONSE)
        duplicate = "PQ_DUPLICATE" if epoch is not None else "FORMAT"
        row, extension = parse(row_raw, duplicate), parse(extension_raw, duplicate)
        need(packed(row) == row_raw and packed(extension) == extension_raw)
        transitions = transitions_of(trust)
        named_view = epoch_view(row, row.get("row") if type(row) is dict else None, epoch)
        allowed_purposes = None if not transitions else (trust["purpose"],) + tuple(t["row_hash"] for t in transitions)
        row_shape(named_view, trust, allowed_purposes)
        need(row["bundle_sha256"] == parts[1][7:].decode("ascii") and row["pa_hash"] == payload["anchor"]
             and row["bundle_schema"] == payload["schema"], "HEAD_MISMATCH")
        named_session_in_extension(row, extension)
        lines.append("PASS: " + LABELS[1])

        step = 2
        seen, seen_numbers = set(), set()
        reading_hashes, decided_hashes, decisions = set(), set(), []
        # Pinned transitions may appear only in chain order, at most once each; each session row binds the purpose in force at that row.
        amendments, next_t, purpose = {}, 0, trust["purpose"]
        expected_rp = None
        dual_start = None
        for number, entry in enumerate(extension, 20):
            view = epoch_view(entry, number, epoch)
            if view is not entry and dual_start is None:
                dual_start = number
            expected_t = transitions[next_t] if next_t < len(transitions) else None
            if is_amendment(entry, expected_t):
                amendment_shape(view, expected_t, trust)
                need(digest_amendment(entry) == entry["this_hash"], "ROW_EDITED")
                need(entry["this_hash"] == expected_t["row_hash"], "HEAD_MISMATCH")
                amendments[number] = expected_t
                expected_rp = entry["maker_evidence"]["authorization_receipt"]["rp_id"]
                purpose = expected_t["row_hash"]
                next_t += 1
                continue
            if is_lineage_link(entry):
                lineage_link_shape(view)
                need(digest_row(entry) == entry["this_hash"], "ROW_EDITED")
                continue
            if is_decision(entry):
                decision_shape(view, trust)
                need(digest_row(entry) == entry["this_hash"], "ROW_EDITED")
                need(entry["row"] not in seen_numbers, "DUPLICATE_ROW")
                check_decision_target(entry, reading_hashes, decided_hashes)
                check_decision_receipt(entry, trust, expected_rp)
                seen_numbers.add(entry["row"])
                decisions.append(entry)
                continue
            row_shape(view, trust, (purpose,))
            need(digest_row(entry) == entry["this_hash"], "ROW_EDITED")
            # Recomputed equal hashes with different bodies require a SHA-256
            # collision, already outside this record's hash/signature guarantee.
            # Equal bodies repeat the bundle digest, so no separate hash set.
            need(entry["bundle_sha256"] not in seen and entry["row"] not in seen_numbers, "DUPLICATE_ROW")
            seen.add(entry["bundle_sha256"])
            seen_numbers.add(entry["row"])
            reading_hashes.add(entry["this_hash"])
        lines.append("PASS: " + LABELS[2])

        step = 3
        if read_public is None:
            raise OSError()
        r18, r19 = published_row(read_public, 18, trust), published_row(read_public, 19, trust)
        need(r18["this_hash"] == trust["purpose"] and r19["this_hash"] == trust["head"], "HEAD_MISMATCH")
        need(r19["parent_hash"] == r18["this_hash"] and r19["purpose_row_hash"] == r18["this_hash"], "HEAD_MISMATCH")
        # The PA in force: row 19's published PA until the first amendment, then each pinned successor PA after its row.
        need(not transitions or transitions[0]["predecessor_pa"] == r19["purpose_sha256"], "HEAD_MISMATCH")
        active_pa = r19["purpose_sha256"] if next_t == 0 else transitions[next_t - 1]["successor_pa"]
        if not is_decision(extension[-1]):
            need(row["pa_hash"] == active_pa, "HEAD_MISMATCH")
        parent, last, pa = trust["head"], None, r19["purpose_sha256"]
        required_head = epoch.get("required_head") if epoch else None
        if required_head:
            need(19 + len(extension) >= required_head["row"], "PQ_TRUNCATED")
        for number, entry in enumerate(extension, 20):
            if epoch and epoch["first_row"] == 20 and number == 20:
                need(parent == epoch["predecessor"], "PQ_TRANSITION")
            if epoch and number == epoch["first_row"] - 1:
                need(entry["this_hash"] == epoch["predecessor"], "PQ_TRANSITION")
            if required_head and number == required_head["row"]:
                need(entry["this_hash"] == required_head["digest"], "PQ_HEAD_MISMATCH")
            # Row numbers are physical positions. The amendment carries no number of its own; it takes one position.
            if number in amendments:
                stamp, pa = amendment_moment(entry["timestamp"]), amendments[number]["successor_pa"]
            elif is_lineage_link(entry):
                if entry["event_type"] == ENROLLMENT_EVENT:
                    need(entry["sequence"] == number, "ROW_MISSING_OR_REORDERED")
                stamp = last
            else:
                need(entry["row"] == number, "ROW_MISSING_OR_REORDERED")
                if not is_decision(entry):
                    need((not transitions and entry["row"] != row["row"]) or entry["pa_hash"] == pa, "HEAD_MISMATCH")
                stamp = moment(entry["timestamp"])
            need(entry["parent_hash"] == parent, "HEAD_MISMATCH" if number == 20 else "ROW_MISSING_OR_REORDERED")
            need(last is None or stamp >= last, "TIMESTAMP_ROLLBACK")
            parent, last = entry["this_hash"], stamp
        lines.append("PASS: " + LABELS[3])

        step = 4
        r15 = published_row(read_public, 15, trust)
        witness = r19["signature_envelope"]["public_key_raw_hex"]
        need(hex64(witness) and hashlib.sha256(bytes.fromhex(witness)).hexdigest() == r15["child_public_key_sha256"] == trust["witness_fp"], "KEY_MISMATCH")
        # Enrollment predicate adapted from check_public.py:152-153; scope is
        # additionally required by this r5 contract. Exact public pins bind it.
        need(r15["this_hash"] == trust["enrollment"] and r15["status"] == "active" and r15["purpose"] == "witness_signing"
             and r15["key_role"] == "witness" and r15["scope_id"] == "scope:telos-commissioning-chain")
        if verify_signature is None:
            verify_signature = (dependency or crypto_backend)()
        witness_count = root_count = 0
        if dual_start is not None:
            root = root_key(read_public, trust)
            check_pq = pq_backend()
            root_pq, witness_pq = pq_enrollment(read_public, trust, epoch, root, verify_signature, check_pq)
        for number, entry in enumerate(extension, 20):
            if dual_start is not None and number >= dual_start:
                if is_lineage_link(entry):
                    if entry["event_type"] == CHILD_ISSUE_EVENT:
                        need(entry["root_key_id"] == "sha256:" + trust["root_fp"]
                             and entry["scope_id"] == epoch["chain_scope"], "PQ_ROLE")
                    verify_pair(entry, root, root_pq, witness_pq, verify_signature, check_pq)
                    root_count += 1
                else:
                    verify_pair(entry, witness, witness_pq, root_pq, verify_signature, check_pq)
                    witness_count += 1
                continue
            if is_lineage_link(entry):
                continue
            if is_decision(entry):
                verify_decision_signature(entry, witness, trust["witness_fp"], verify_signature)
                continue
            if number in amendments:
                # The Witness key attests the amendment row. This is not the Maker approval, which the row records
                # as evidence and which this checker does not verify.
                signature = amendment_signature(entry["signature_envelope"], trust["witness_fp"])
                need(entry["signature_envelope"]["public_key_raw_hex"] == witness, "KEY_MISMATCH")
            else:
                signature = envelope_signature(entry["signature_envelope"], trust["witness_fp"])
            need(verify_signature(witness, signature, entry["this_hash"].encode("ascii")) is True, "SIGNATURE_INVALID")
        lines.append("PASS: " + LABELS[4])

        step = 5
        if dual_start is None:
            root = root_key(read_public, trust)
        signature = envelope_signature(r15["signature_envelope"], trust["root_fp"])
        need(verify_signature(root, signature, r15["this_hash"].encode("ascii")) is True, "SIGNATURE_INVALID")
        lines.append("PASS: " + LABELS[5])
        if dual_start is not None:
            lines.append(f"PQ coverage: SLH-DSA-SHA2-128s + Ed25519; rows {dual_start}-{number} inclusive; "
                         f"Witness rows {witness_count}; root links {root_count}; root-signed Witness enrollment verified")
        lines.extend((ORIGIN_ATTESTED, SCOPE))   # only after all six checks pass
        decisions = [entry for entry in decisions if entry["reading_row_hash"] == row["this_hash"]]
        if decisions:
            lines.extend(format_decision_lines(decisions))
        else:
            lines.append(NO_DECISION_RECORDED)
        return finish(3 if payload['schema'] == 'tes.page.session-bundle/4' and rc == 3 else 0)
    except DependencyUnavailable:
        lines.append("UNAVAILABLE: DEPENDENCY")
        return finish(2)
    except OSError:
        lines.append("UNAVAILABLE: IO")
        return finish(2)
    except Invalid as exc:
        lines.extend(("REASON: " + exc.reason, "FAIL: " + (ANSWER_LABEL if answer_failed else LABELS[step])))
        return finish(1)
    except (ValueError, TypeError, KeyError, IndexError, UnicodeError, OverflowError, RecursionError):
        lines.append("REASON: FORMAT")
        lines.append("FAIL: " + LABELS[step])
        return finish(1)


def read_file(path, maximum):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(maximum + 1)
    finally:
        os.close(fd)


def main(argv=None, out=None):
    argv = sys.argv[1:] if argv is None else argv
    out = sys.stdout if out is None else out
    if len(argv) != 2 or sys.version_info < (3, 11):
        rc, lines = 2, ["UNAVAILABLE: USAGE OR PYTHON VERSION", LIMITS]
    else:
        try:
            wire = read_file(argv[0], MAX_WIRE)
            directory = Path(argv[1])
            rc, lines = verify_bytes(wire, read_public=lambda name: read_file(directory / name, MAX_PUBLIC_FILE))
        except OSError:
            rc, lines = 2, ["UNAVAILABLE: IO", LIMITS]
    out.write("\n".join(lines) + "\n")
    return rc


PUBLIC_TRUST = dict(PUBLIC_TRUST, files={**PUBLIC_TRUST["files"], 'trust/slh-dsa/witness-enrollment.json': '36ab0b54892a228f57ff40322d7a902fef0d43dd21bb4758f5a15529d738fffa'}, pq_epoch={'chain_scope': 'scope:telos-commissioning-chain', 'first_row': 97, 'predecessor': 'f3316d40a0d1613ade82ae8ffbfa01a03db0d0e800d8dee827e6fe12129e5bfb', 'root_public_key_hex': 'd008e706f9316bca2df8dce2b7d2437c7b8b842982ed6e354ff918d1b19fd559', 'enrollment_file': 'trust/slh-dsa/witness-enrollment.json'})

if __name__ == "__main__":
    raise SystemExit(main())
