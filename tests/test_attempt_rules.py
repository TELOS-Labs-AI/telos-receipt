"""The session checker's rules for a recorded answer attempt, at the functions that decide them."""
import pytest

from telos_receipt import session

DIRECT = ("bad_disposition", "foreign_source", "quote_not_in_source", "uncited_sentence", "truncated", "empty")


@pytest.fixture(scope="module")
def rules():
    path = session._CHECKER.with_name("verify_bundle.py")
    namespace = {"__name__": "companion", "__file__": str(path)}
    exec(compile(path.read_bytes(), str(path), "exec"), namespace)
    return namespace


def screened(**changes):
    return {"rule": "lead_screen", "candidate_sha256": "a" * 64,
            "checks": {**dict.fromkeys(DIRECT, "pass"), "lead_screen": "fail"}, **changes}


def miss(**changes):
    return {"sid": "S1", "quote_sha256": "b" * 64, "quote_len": 10, "longest_match": 9, **changes}


def test_lead_screen_and_reason(rules):
    check = rules["screened_attempt"]
    for good in (screened(), screened(reason="regenerate_too_long"), {"rule": None, "checks": None}):
        check(good, "quotes.v1")
    for bad in (screened(reason="other"), {"rule": "unknown", "checks": None}, screened(rule="empty"),
                {"rule": "empty", "checks": None, "reason": "regenerate_too_long"},
                screened(candidate_sha256=None), screened(checks=None),
                screened(checks={**screened()["checks"], "lead_screen": "pass"}),
                screened(checks={**screened()["checks"], "empty": "fail"}),
                screened(checks={"lead_screen": "fail"})):
        with pytest.raises(ValueError, match="SCHEMA"):
            check(bad, "quotes.v1")


def test_quote_miss(rules):
    check = rules["quote_miss"]
    check({"rule": "empty"})
    for good in (miss(), miss(longest_match=0), miss(quote_len=0, longest_match=0)):
        check({"rule": "quote_not_in_source", "quote_miss": good})
    for bad in (miss(sid=""), miss(quote_sha256="b"), miss(quote_len=-1), miss(longest_match=10),
                miss(quote_len=0, longest_match=1), miss(extra=1), {"sid": "S1"}):
        with pytest.raises(ValueError, match="SCHEMA"):
            check({"rule": "quote_not_in_source", "quote_miss": bad})
    with pytest.raises(ValueError, match="SCHEMA"):
        check({"rule": "empty", "quote_miss": miss()})
