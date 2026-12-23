"""Answer readings in a session download must match the recorded answer rows.

Both sessions are synthetic: one direct turn, and two native turns that also
carry their question rows. Each refusal changes one thing in a session that passes.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

from telos_receipt import verify_session

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")

FIXTURE = Path(__file__).parent / "fixtures" / "two-transition-session.json"
ANSWER = "ANSWER READINGS MATCH RECORDED ROWS"
OTHER = "f" * 64


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(value, *without):
    return hashlib.sha256(canonical({k: v for k, v in value.items() if k not in without})).hexdigest()


def load(kind):
    return json.loads(json.loads(FIXTURE.read_text(encoding="utf-8"))[kind])


def check(payload):
    raw = canonical(payload)
    return verify_session(b"\n".join([b"TES-SESSION-BUNDLE/1", b"sha256:" + hashlib.sha256(raw).hexdigest().encode(),
                                      base64.b64encode(raw), b""]))


def settle(payload):
    """Recompute every hash that covers a row, so a row edit is wrong only in what it claims."""
    events = payload["session_manifest"]["events"]

    def repoint(old, new):
        for event in events:
            for ref in event["data"].get("references", ()):
                if ref["sha256"] == old:
                    ref["sha256"] = new

    for name, reading in (("request_observations", "question_reading"), ("answer_observations", "answer_reading")):
        previous = None
        for row in payload.get(name, ()):
            old = row["row_hash"]
            if previous is not None:
                row["previous_row_hash"] = previous
            row["row_hash"] = previous = digest(row, "row_hash")
            repoint(old, previous)
            for turn in payload["turns"]:
                if turn[reading].get("row_hash") == old:
                    turn[reading]["row_hash"] = previous
                    if name == "request_observations" and turn["snapshot"]:
                        turn["snapshot"]["id"] = turn["snapshot"]["steps"][0]["row"] = previous
    turns = canonical(payload["turns"])
    events[-1]["data"]["streams"]["projection"] = {"size": len(turns), "sha256": hashlib.sha256(turns).hexdigest()}
    previous = None
    for event in events:
        event["previous_event_sha256"] = previous
        event["event_sha256"] = previous = digest(event, "event_sha256")
    payload["session_manifest"]["digest"] = digest(payload["session_manifest"], "digest")
    return payload


def accepted(payload, exit_code=3):
    result = check(payload)
    assert (result["exit_code"], result["reason"]) == (exit_code, None), result["lines"]
    assert result["checks"][ANSWER] == "PASS"


def refused(payload, reason):
    result = check(payload)
    assert (result["exit_code"], result["reason"]) == (1, reason), result["lines"]
    assert result["checks"] == {ANSWER: "FAIL"}


@pytest.mark.parametrize("kind", ["session", "native_session"])
def test_recorded_answer_readings_pass(kind):
    accepted(load(kind))
    accepted(settle(load(kind)))


def answer(index=0, **changes):
    return lambda p: p["answer_observations"][index].update(changes)


def question(index=0, **changes):
    return lambda p: p["request_observations"][index].update(changes)


def reading(index=0, **changes):
    return lambda p: p["turns"][index]["answer_reading"].update(changes)


def both(*changes):
    def change(payload):
        for item in changes:
            item(payload)
    return change


def unmeasured(payload):
    payload["answer_observations"][0].update(status="not_measured", not_measured_reason="over_budget")


def repeated_question(payload):
    rows = payload["request_observations"]
    rows.append({**rows[0], "timestamp": rows[0]["timestamp"] + 0.5, "row_hash": None})


def unused_answer(**changes):
    def change(payload):
        rows = payload["answer_observations"]
        rows.append({**rows[0], "turn_id": "unused", "row_hash": None, **changes})
    return change


def shared_turn(payload):
    """The second turn's rows name the first turn."""
    turn_id = payload["request_observations"][0]["turn_id"]
    both(question(1, turn_id=turn_id), answer(1, turn_id=turn_id))(payload)


def repeated_turn(payload):
    rows = payload["answer_observations"]
    rows.append({**rows[0], "timestamp": rows[0]["timestamp"] + 0.5, "row_hash": None})


def unshown(**changes):
    """A turn whose answer was never shown, yet which claims an answer reading."""
    def change(payload):
        payload["turns"][0].update(changes)
        payload["coverage"] = "incomplete"
    return change


def no_rows(payload):
    for turn in payload["turns"]:
        turn["answer_reading"] = {"availability": "unavailable"}
    payload.update(answer_observations=[], coverage="incomplete")
    del payload["request_observations"]


def cutoff(**changes):
    def change(payload):
        payload["session_manifest"]["events"][-1]["data"]["streams"]["answer_observations.jsonl"].update(changes)
    return change


def forged_session(payload):
    session_id = "page-" + "9" * 26 + payload["turns"][0]["screen_note"]["session_id"][-6:]
    both(question(session_id=session_id), answer(session_id=session_id))(payload)


ROW, LINK, VALUE = "ANSWER_ROW", "ANSWER_LINK", "ANSWER_VALUE"
NATIVE = {
    "row-extra-field": (ROW, answer(extra=1)),
    "row-schema": (ROW, answer(schema_version="other")),
    "row-timestamp": (ROW, answer(timestamp=1)),
    "row-empty-turn": (ROW, answer(turn_id="")),
    "row-previous-format": (ROW, answer(previous_row_hash="short")),
    "row-other-purpose": (ROW, answer(pa_hash=OTHER)),
    "row-calibration": (ROW, answer(calibration="CALIBRATED")),
    "row-applied": (ROW, answer(applied=True)),
    "row-not-measured": (ROW, unmeasured),
    "row-embedder": (ROW, answer(embedder_id="other")),
    "row-direct-producer": (ROW, answer(producer="page_direct_call")),
    "row-other-turn": (LINK, answer(turn_id="turn-99999999-abcdefgh")),
    "row-other-question": (LINK, answer(question_commitment=OTHER)),
    "row-other-answer": (LINK, answer(rendered_answer_sha256=OTHER)),
    "row-unused": (LINK, unused_answer()),
    "row-unused-other-producer": (ROW, unused_answer(producer="other")),
    "row-shares-a-turn": (LINK, shared_turn),
    "rows-and-questions-absent": (LINK, no_rows),
    "row-repeated-turn": (LINK, repeated_turn),
    "row-value": (VALUE, answer(answer_fidelity={"purpose": 0.5, "scope": 0.5})),
    "row-value-range": (VALUE, answer(answer_fidelity={"purpose": 2, "scope": 0.5})),
    "row-value-extra-field": (VALUE, lambda p: p["answer_observations"][0]["answer_fidelity"].update(extra=0.5)),
    "value-range-in-both": (VALUE, both(answer(answer_fidelity={"purpose": 2, "scope": 0.5}),
                                        reading(answer_fidelity={"purpose": 2, "scope": 0.5}))),
    "row-value-fields": (VALUE, answer(answer_fidelity={"purpose": 0.5})),
    "question-extra-field": (ROW, question(extra=1)),
    "question-schema": (ROW, question(schema_version="other")),
    "question-previous-format": (ROW, question(previous_row_hash="short")),
    "question-empty-turn": (ROW, question(turn_id="")),
    "question-purpose-format": (ROW, question(pa_hash="short")),
    "question-other-purpose": (LINK, question(pa_hash=OTHER)),
    "question-repeated": (LINK, repeated_question),
    "question-other-commitment": (LINK, both(question(question_commitment=OTHER), answer(question_commitment=OTHER))),
    "question-other-session": (LINK, question(session_id="page-" + "8" * 26 + "000001")),
    "session-not-the-screened-one": (LINK, forged_session),
    "questions-missing": (LINK, lambda p: p.pop("request_observations")),
    "question-row-missing": (LINK, lambda p: p["request_observations"].pop()),
    "answer-not-in-snapshot": (LINK, unshown(snapshot=None)),
    "answer-not-disclosed": (LINK, unshown(disposition=None)),
    "reading-availability": (ROW, reading(availability="other")),
    "reading-no-row": (ROW, lambda p: p["turns"][0]["answer_reading"].pop("row_hash")),
    "reading-row-format": (ROW, reading(row_hash="short")),
    "reading-extra-field": (ROW, reading(extra=1)),
    "reading-other-purpose": (ROW, reading(pa_hash=OTHER)),
    "reading-precision": (ROW, reading(precision=5)),
    "reading-applied": (ROW, reading(applied=True)),
    "reading-value-range": (VALUE, reading(answer_fidelity={"purpose": 2, "scope": 0.5})),
    "reading-value-extra-field": (VALUE, lambda p: p["turns"][0]["answer_reading"]["answer_fidelity"].update(extra=0.5)),
    "reading-unknown-reason": (ROW, lambda p: p["turns"][0].update(
        answer_reading={"availability": "unavailable", "reason": "other"})),
    "reading-unavailable-extra-field": (ROW, lambda p: p["turns"][0].update(
        answer_reading={"availability": "unavailable", "extra": 1})),
    "cutoff-without-answers": (LINK, cutoff(size=0)),
}


@pytest.mark.parametrize("name", NATIVE)
def test_changed_native_answer_record_is_refused_with_its_reason(name):
    reason, change = NATIVE[name]
    payload = load("native_session")
    accepted(payload)
    change(payload)
    refused(settle(payload), reason)


def swap(payload):
    payload["answer_observations"].reverse()


UNSETTLED = {
    "row-edited": (ROW, answer(timestamp=1797550009)),
    "question-edited": (ROW, question(timestamp=1797550009)),
    "rows-reordered": (LINK, swap),
    "rows-not-a-list": (ROW, lambda p: p.update(answer_observations={})),
    "row-not-an-object": (ROW, lambda p: p.update(answer_observations=[1])),
    "questions-not-a-list": (ROW, lambda p: p.update(request_observations={})),
    "question-not-an-object": (ROW, lambda p: p.update(request_observations=[1])),
    "questions-without-answers": (ROW, lambda p: p.pop("answer_observations")),
    "reading-points-elsewhere": (LINK, reading(row_hash=OTHER)),
    "reading-uses-another-row": (LINK, lambda p: p["turns"][1].update(answer_reading=p["turns"][0]["answer_reading"])),
}


@pytest.mark.parametrize("name", UNSETTLED)
def test_native_rows_must_match_their_own_hashes_and_order(name):
    reason, change = UNSETTLED[name]
    payload = load("native_session")
    accepted(payload)
    change(payload)
    refused(payload, reason)


def test_two_turns_cannot_share_one_answer_row():
    """A copied turn with its own member entry agrees with the row in every other field."""
    payload = load("native_session")
    accepted(payload)
    events, twin = payload["session_manifest"]["events"], "0" * 31 + "3"
    copies = json.loads(json.dumps(events[1:3]))
    for copy in copies:
        copy["data"]["id"] = twin
    events[-1:-1] = copies
    for number, event in enumerate(events):
        event.update({k: number + events[0][k] for k in ("sequence", "seq", "index") if k in event})
    turn = json.loads(json.dumps(payload["turns"][0]))
    card = turn["question_reading"]["card_id"]
    turn["question_reading"]["card_id"] = card[:-1] + ("0" if card[-1] != "0" else "1")
    turn["member_id"] = twin
    payload["turns"].append(turn)
    refused(settle(payload), LINK)


@pytest.mark.parametrize(("change", "reason"), [
    (lambda p: p.pop("answer_observations"), LINK),
    (answer(producer="other"), ROW),
    (lambda p: p["answer_observations"][0].pop("producer"), ROW),
    (answer(rendered_answer_sha256=OTHER), LINK),
    (answer(question_commitment=OTHER), LINK),
    (answer(answer_fidelity={"purpose": 0.5, "scope": 0.5}), VALUE),
], ids=["row-missing", "other-producer", "no-producer", "other-answer", "other-question", "other-value"])
def test_changed_direct_answer_record_is_refused_with_its_reason(change, reason):
    payload = load("session")
    accepted(payload)
    change(payload)
    refused(settle(payload), reason)


def test_missing_direct_answer_reading_is_reported_as_a_gap():
    payload = load("session")
    payload["answer_observations"] = []
    payload["turns"][0]["answer_reading"] = {"availability": "unavailable", "reason": "not_written_in_time"}
    payload["coverage"] = "incomplete"
    result = check(settle(payload))
    assert (result["exit_code"], result["reason"]) == (3, None), result["lines"]
    assert result["coverage"].startswith("Session projection coverage: incomplete")
    payload["coverage"] = "complete"
    assert check(payload)["exit_code"] == 1


def test_earlier_formats_cannot_carry_answer_rows():
    payload = load("plain_session")
    assert check(payload)["exit_code"] == 3
    payload["answer_observations"] = []
    refused(payload, ROW)


def unknown_reference(payload):
    """One more reference, of a kind the format does not know, declared as a gap."""
    payload["session_manifest"]["events"][2]["data"]["references"].append({"kind": "other", "sha256": OTHER})
    payload["coverage"] = "incomplete"


def unknown_stream(payload):
    streams = payload["session_manifest"]["events"][-1]["data"]["streams"]
    streams["other.jsonl"] = streams["answer_observations.jsonl"]


def pointer_on_direct_turn(payload):
    """The pointer agrees with the screen note, so only its presence is wrong."""
    turn = payload["turns"][0]
    turn["pointer"] = {"row_hash": turn["screen_note"]["pointer_row_hash"],
                       "rendered_answer_sha256": turn["screen_note"]["rendered_answer_sha256"]}


@pytest.mark.parametrize(("kind", "change"), [
    ("native_session", unknown_reference),
    ("native_session", unknown_stream),
    ("session", pointer_on_direct_turn),
    ("native_session", lambda p: p["turns"][0]["question_reading"]["request_fidelity"].update(purpose=2)),
], ids=["reference-kind", "stream-name", "direct-pointer", "question-value-range"])
def test_other_session_fields_stay_closed(kind, change):
    payload = load(kind)
    accepted(payload)
    change(payload)
    result = check(settle(payload))
    assert (result["exit_code"], result["reason"]) == (1, "FORMAT"), result["lines"]
    assert ANSWER not in result["checks"]
