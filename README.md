# telos-receipt

The canonical **unsigned integrity-hash receipt contract** for TELOS AI Labs.

This package writes `telos/0.1-unsigned` receipts and recomputes their integrity
hash. Two other public repositories use the same envelope:

- [telos-mcp](https://github.com/TELOS-Labs-AI/telos-mcp) mints a receipt with
  this package each time its (stub) governance scorer scores an action.
- [telos-verify](https://github.com/TELOS-Labs-AI/telos-verify) is the offline
  command-line verifier. It checks a receipt's structure, field forms and
  integrity hash. The builders here refuse the specific inputs listed in
  [What the builders refuse](#what-the-builders-refuse), each of which telos-verify
  fails on a single receipt.

The unsigned envelope API uses only the Python standard library. Optional
native-v2 receipt verification requires `telos-receipt[native]`. Both APIs run
offline.

For an action receipt, see the [published unsigned receipt format](https://telos-labs.ai/depth/docs/receipt-spec).
For a TES session download, follow the [session verification guide](https://telos-labs.ai/TES/verify-steps).

## Install

```bash
python3 -m pip install telos-receipt            # envelope API, no dependencies
python3 -m pip install 'telos-receipt[native]'  # native receipts and signed sessions
```

The envelope API needs Python 3.10 or later and no other package. `verify_session`
needs Python 3.11 or later. The `[native]` extra adds `cryptography` 50.0.2 or
later, which native receipt checks and Ed25519 session signatures use.

### From a clone

From the repository root, run this envelope check with Python alone. It prints `match=True signature_verified=False`.

```bash
python3 -c 'from telos_receipt import build_receipt, verify_receipt; print("match={match} signature_verified={signature_verified}".format(**verify_receipt(build_receipt("note", {"value": 1}, "sample"))))'
```

For native receipts or signed sessions, install the extra from the same directory
with `python3 -m pip install '.[native]'`. To check the bundled native receipt, run
`python3 -m telos_receipt.native < tests/native-request.json`
(https://github.com/TELOS-Labs-AI/telos-receipt/blob/main/tests/native-request.json).

## The envelope

```json
{
  "receipt_version": "telos/0.1-unsigned",
  "kind": "action_governed",
  "agent_id": "...",
  "payload": { "...": "..." },
  "issued_at": "<iso8601>",
  "integrity_hash": "sha256:<hex over canonical payload>",
  "covered_fields": "payload (canonical JSON, sort_keys, compact separators)",
  "signing_status": "unsigned_integrity_hash",
  "signature": null,
  "engine": "telos v0.1 (unsigned integrity-hash; no governance engine wired)"
}
```

**Canonical form, stated exactly** (independent verifiers MUST match all six or payloads will falsely mismatch): keys sorted, compact separators (`,` `:`), NaN/Infinity refused, and **ASCII-escaped output** (Python `json.dumps` default `ensure_ascii=True`: non-ASCII characters serialize as `\uXXXX` escapes, including UTF-16 surrogate pairs for astral characters). A verifier emitting raw UTF-8 will compute a different hash on any non-ASCII payload. Two further rules govern numbers, because the action receipt carries floats:

5. **Number formatting.** Floats serialize as Python's shortest round-trip `repr`: `0.1` emits `0.1`, not `0.10000000000000001`. This is **not** the same as the ECMAScript Number-to-String algorithm (`JSON.stringify`): Python emits `1.0` and `1e-05` where ECMAScript emits `1` and `0.00001`. Within the canonical number domain that `build_receipt` enforces (non-zero floats with 0.0001 <= |x| < 1e16) the two agree on every non-integral float; they still differ on integral floats such as `1.0`, which rule 6 makes significant. A non-Python verifier MUST reproduce Python's formatting, including the trailing `.0`, or float-bearing payloads will mismatch.
6. **Number type is significant.** JSON has a single number type, but this contract preserves the payload's Python type: `1` (int) and `1.0` (float) are distinct inputs producing distinct hashes. A reimplementation that collapses `1.0` to `1` cannot reproduce a float-typed hash. `build_action_receipt` puts `composite_score` and `scores` into the payload with the caller's numeric types (an `int` stays an `int`, a `float` stays a `float`), so this rule is load-bearing for action receipts.

### Known-answer vectors

Recomputed from this package on CPython 3.11 / 3.12 / 3.14 (byte-identical on all three). Each entry is the exact ASCII-escaped canonical JSON that `compute_integrity_hash` produces (the string that is UTF-8 encoded and SHA-256'd), followed by the hash it returns. Copy the escaped string verbatim. The second vector is a non-ASCII payload (`e` + combining accent U+0301, Cyrillic, and an astral emoji), shown as its escaped canonical form because that is what actually gets hashed:

```
{"action":"wrote_file","path":"demo.txt"}
    sha256:acd144a9dc2a2d19c13d1ef5119759ae963c406d7e980b017e00cb163517f692

{"msg":"cafe\u0301 \u043c\u0438\u0440 \ud83d\ude80"}
    sha256:f9c77a03300b6507b66feccb530a6e3ed9eb0fe80f27c3a269559de15d0a0911

{"composite_score":0.1,"scores":{"purpose":0.9,"scope":0.8}}
    sha256:3d3fbf211d5c93140e5a55713c571544718b1d59c581e19e134a74664b025f54

{"v":1}
    sha256:afbf9d0f3560b0fd7795e81c42a0a79ee6b6fc67e064f77826aee642cad28d91

{"v":1.0}
    sha256:f3c8be97307d38261061fa08e74365e54a239cddb1d189f3bea18022adbe2f35
```

The float payload exercises rule 5; the last two vectors differ by number type alone (rule 6).

## What the integrity hash does and does not tell you

- **Does:** confirm the `payload` matches the `integrity_hash` recorded in the
  receipt (it detects alteration of the payload relative to that hash).
- **Does NOT:** prove who issued it, when, or that the payload+hash pair was not
  minted fresh. Anyone can compute the same hash over any payload. Authorship
  and time need a signature, which this contract does not provide yet.

`verify_receipt` checks the payload-to-hash binding ONLY. It does not read, trust,
or validate a receipt's `signature` or `signing_status` fields; its result always
reports `signature_verified: false` and the library's own unsigned
`signing_status` constant, never the receipt's self-declared value.

## TES session downloads

`verify_session` checks TES session downloads published by TELOS against the pinned
Record of Trust files. It does not check records signed with your own keys.
Purpose-approval verification is not in this version. A download starts with the
line `TES-SESSION-BUNDLE/1` or `TES-SESSION-BUNDLE/2`. A copy of the five Record
files and a signed sample download is in the repository at
https://github.com/TELOS-Labs-AI/telos-receipt/tree/main/tests/fixtures/signed-session.

`verify_session(wire, public_files=None)` takes the download as bytes. For a signed
download, supply a dictionary mapping Record of Trust filenames to their original
bytes: five files for a two-signature record, four for an earlier one. The checker compares each file with its published digest.
Session checking requires Python 3.11 or later. Install `telos-receipt[native]`
for Ed25519 signature checks. The SLH-DSA check is included and needs nothing more.

Signed records at commissioning row 97 or later, starting December 14, 2026,
carry two signatures: Ed25519 and the post-quantum scheme SLH-DSA-SHA2-128s.
Both must verify. A record with only one is refused. The fifth file,
`trust/slh-dsa/witness-enrollment.json`, enrolls the second key. Earlier
records keep their original checks and do not need it.

The standalone checker on the session verification guide pins its own `cryptography`
version. This package does not use that pin: with the `[native]` extra it verifies
the published signed sample (exit 0) and rejects the changed-signature sample (exit 1).

For a two-signature record, put the download beside a `record-bundle` folder
that holds all five files:

```python
# Two-signature record: five Record files
from pathlib import Path
from telos_receipt import verify_session

record = Path("record-bundle")
names = ("ROOT-KEY.md", "entries/commissioning/15.json",
         "entries/commissioning/18.json", "entries/commissioning/19.json",
         "trust/slh-dsa/witness-enrollment.json")
public_files = {name: (record / name).read_bytes() for name in names}
result = verify_session(Path("tes-session-bundle.txt").read_bytes(), public_files)
print(*result["lines"], sep="\n")
print("exit_code", result["exit_code"])
```

From the command line, `python3 -m telos_receipt verify-session tes-session-bundle.txt --record record-bundle`
prints the same lines and exits with the same code. Without `--record` no Record
files are supplied. A `--record` that is not a folder, or cannot be looked at, gives exit 2 and one line.
If the lines cannot be written to standard output, the command exits 2.

An earlier, one-signature record needs four:

```python
# One-signature record: four Record files
from pathlib import Path
from telos_receipt import verify_session

record = Path("record-bundle")
names = ("ROOT-KEY.md", "entries/commissioning/15.json",
         "entries/commissioning/18.json", "entries/commissioning/19.json")
public_files = {name: (record / name).read_bytes() for name in names}
result = verify_session(Path("tes-session-bundle.txt").read_bytes(), public_files)
print(*result["lines"], sep="\n")
print("exit_code", result["exit_code"])
```

These examples read the files before they call the SDK. If one is missing from
the folder, Python stops with `FileNotFoundError` and no check runs. The exit
codes below come from `verify_session` itself.

`exit_code` is 0 for a completed attested check, 1 for invalid input, 2 when
checking is unavailable, or 3 for an unattested session or an attested session
with incomplete projection coverage. A needed file left out of `public_files`
gives exit 2 with the reason `IO`. A changed one gives exit 1 with `ROW_EDITED`. Two-signature records
also print a `PQ coverage` line naming the rows checked. Read `attestation` and `coverage` together.
When a record carries answer readings, `checks` also has `ANSWER READINGS MATCH RECORDED ROWS`.
It compares the readings with the rows in the same record. It does not say the answer is right. A mismatch gives
exit 1 with `ANSWER_ROW`, `ANSWER_LINK` or `ANSWER_VALUE`.
`checks` maps each reported check label to `PASS` or `FAIL`. Fields for a reason,
coverage, or attestation hold `None` until the checker reports one. The download
limit is 4,000,000 bytes and each public file is limited to 512,000 bytes.
See the [session verification guide](https://telos-labs.ai/TES/verify-steps) for
the Record files and the scope of each check.

## Signed receipts

This package signs nothing. Today `telos/0.2-ed25519` receipts are written by
`telos_sign.py` in the telos-verify repository, and no public tool writes
`telos/0.3-ed25519`. This package writes unsigned `telos/0.1-unsigned` receipts only. Signing is not a
fill-in of the `signature` field on a 0.1 receipt: telos-verify defines signed
receipts as separate versions (`telos/0.2-ed25519`, and `telos/0.3-ed25519`, which
adds payload fields and uses a different verdict vocabulary), and it reports a
0.1 receipt that carries a signature as INCOMPLETE (`TV-SIG-001`). See the version
table at the top of the
[telos-verify README](https://github.com/TELOS-Labs-AI/telos-verify#readme).

## API

Build a receipt, save it, then read the file back and check it:

```python
import json
from pathlib import Path
from telos_receipt import build_action_receipt, verify_receipt

r = build_action_receipt(
    action_name="write_file",
    action_params={"path": "/tmp/x"},
    agent_id="demo-agent",
    verdict="EXECUTE",
    composite_score=0.81,
    scores={"purpose": 0.9, "scope": 0.8},
    pa_id="pa::demo-agent::v1",
)
Path("receipt.json").write_text(json.dumps(r, indent=2), encoding="utf-8")

result = verify_receipt(json.loads(Path("receipt.json").read_text(encoding="utf-8")))
print(f"match={result['match']} signature_verified={result['signature_verified']}")
```

It prints `match=True signature_verified=False`. A match means the supplied
payload matches the recorded hash. A match covers the payload and its
`integrity_hash` only, not the outer fields (`agent_id`, `signature`,
`signing_status` and the rest of the envelope): changing those still gives
`match=True`. `verify_receipt` returns these keys: `match`, `stated_integrity_hash`,
`recomputed_integrity_hash`, `covered_fields`, `signature_verified`, `signing_status`,
`note` and `reason`.

Now change one number in a copy and leave its hash alone:

```python
import json
from pathlib import Path
from telos_receipt import verify_receipt

changed = json.loads(Path("receipt.json").read_text(encoding="utf-8"))
changed["payload"]["composite_score"] = 0.82   # was 0.81
Path("changed.json").write_text(json.dumps(changed, indent=2), encoding="utf-8")
print(f"match={verify_receipt(changed)['match']}")
```

It prints `match=False`. Anyone who edits the payload can also replace the hash,
so a match says nothing about who wrote the receipt.

The same check from the command line prints the full result as one line of JSON:

```bash
python3 -m telos_receipt verify-receipt receipt.json   # exit 0, "match":true
python3 -m telos_receipt verify-receipt changed.json   # exit 1, "match":false
```

`python3 -m telos_receipt --help` lists the commands. `verify-receipt` checks the payload
hash only; telos-verify is the full receipt check. It exits 0 on a match; exit 1: does not match, or is not a receipt
(not JSON, cut off, nested too deep, a key written twice, or a `receipt_version` that is not exactly
`telos/0.1-unsigned`); exit 2: the file cannot be opened or read whole, or is not a plain file, or the result cannot be
written to standard output. The output line is always strict JSON: an `integrity_hash` that JSON cannot carry (`NaN`,
`Infinity`, or nested too deep to print) is shown as `"a value this line cannot show"`. The command checks
`telos/0.1-unsigned` receipts only; use telos-verify for any other version. `verify_receipt()` in Python checks the
payload hash alone and does not read `receipt_version`. Code that reads a receipt itself should know that plain `json.load` keeps the last of two equal
keys, so use the command for files from others.
On all three commands, help text or a result that cannot be written to standard output (closed, a broken pipe, not
writable, or a full non-blocking pipe) gives exit 2 and the line `cannot write the result` on standard error. Exit 2 can
leave the start of a line on standard output, cut off where the pipe or disk was full. A usage
error exits 2, also when standard error cannot be written.
These stream cases were run on macOS with CPython 3.10, 3.11, 3.12, 3.14 and 3.15. The 3.15 run had no
`cryptography`, so no native `PASS` was run there.
An exit 1 with no result line (no JSON line, no session lines) is not a verdict. For example, if standard input,
output or error is a folder, Python itself stops before any package code runs and exits 1, with a
`Fatal Python error: init_sys_streams` message when standard error is not the folder. This was seen on macOS; a folder as input on Linux is untested.
The exit codes on this page are for the command line: calling `main()` from inside another Python program with a closed
or replaced standard stream promises none of them. After such a call, `sys.stdout` or `sys.stderr` can be `None` if
writing to it failed; a stream that works is left in place.

To check both files with the independent verifier:

```bash
git clone https://github.com/TELOS-Labs-AI/telos-verify.git
python3 telos-verify/telos_verify.py receipt.json   # the recorded hash matches; there is no signature to check
python3 telos-verify/telos_verify.py changed.json   # exit 1: FAIL [TV-HASH-004]
```

### What the builders refuse

Each builder raises on the inputs below rather than write a receipt that
telos-verify fails. Each of these refusals starts its message with the telos-verify
check id from the "Check" column (for example `TV-S2-005: ...`). The
"Applies to" column says which builder checks which row: `build_action_receipt`
fixes `kind` and assembles the payload itself, then passes it to `build_receipt`,
so both run the same code for the rows they share. The rules are per receipt:
whether a run of receipts forms a contiguous, correctly linked chain is checked by
telos-verify across files, not here.

| Input | Rule | Check | Applies to | Raises |
|---|---|---|---|---|
| `kind` | `str` | `TV-SCHEMA-001` | `build_receipt` | `TypeError` |
| `agent_id`, `engine` | `str` | `TV-SCHEMA-001` | both | `TypeError` |
| `issued_at` | RFC 3339 date-time with a zone, a real calendar date and a real clock time, e.g. `2026-01-01T00:00:00Z` (`2026-02-30` is refused; second 60 is allowed for a leap second; the default is the current UTC time) | `TV-SCHEMA-001` | both | `ValueError`, for a non-`str` as well as a string outside the rule |
| `payload` | a `dict` (JSON object) | `TV-SCHEMA-001` | `build_receipt` | `TypeError` |
| `sequence`, `previous_receipt_integrity_hash` | both or neither; `sequence` an `int` | `TV-CHAIN-004`, `TV-CHAIN-001` | `build_receipt`, payload of any `kind` | `ValueError` if one appears without the other; `TypeError` if `sequence` is not an `int` |
| `action_governed` payload members | exactly `action_name`, `action_params_hash`, `verdict`, `composite_score`, `scores`, `pa_id`, plus optionally the chain pair above; none missing, none undeclared | `TV-SCHEMA-001` | `build_receipt` with `kind="action_governed"` | `ValueError` |
| `action_params_hash` | `sha256:` plus 64 lowercase hex characters | `TV-SCHEMA-001` | `build_receipt` with `kind="action_governed"` | `TypeError` if not a `str`; `ValueError` if malformed |
| `action_name` | `str` | `TV-SCHEMA-001` | both (for `build_receipt`, as an `action_governed` payload member) | `TypeError` |
| `verdict` | one of `ACTION_VERDICTS`: `EXECUTE`, `CLARIFY`, `SUGGEST`, `ESCALATE`, `INERT` | `TV-S2-002` | both (as above) | `TypeError` if not a `str`; `ValueError` if another label |
| `composite_score` | an `int` or `float` (not `bool`) | `TV-S2-003` | both (as above) | `TypeError` |
| `scores` | a `dict` of `int`/`float` values with non-empty `str` labels | `TV-S2-004`, `TV-S2-005` | both (as above) | `TypeError` if not a `dict` or a value is not a number; `ValueError` for an empty label |
| `pa_id` | a non-empty `str` | `TV-SCHEMA-001` (not a `str`), `TV-S2-006` (empty) | both (as above) | `TypeError` if not a `str`; `ValueError` if empty |
| every payload number | integers within ±(2^53 − 1); floats not `-0.0` and, unless zero, with 0.0001 <= abs(x) < 1e16 | `TV-CANON-001` | both, payload of any `kind` | `ValueError` |
| every payload string and key | no unpaired UTF-16 surrogate (a surrogate pair is accepted); a key written as a surrogate pair must not repeat another key or change the key order once parsed | `TV-CANON-002`; `TV-PARSE-001` (repeats), `TV-HASH-004` (reorders) | both, payload of any `kind` | `ValueError` |

`tests/test_cross_verifier.py` (https://github.com/TELOS-Labs-AI/telos-receipt/blob/main/tests/test_cross_verifier.py) checks these rows against the telos-verify CLI (set
`TELOS_VERIFY` to a telos-verify checkout; without it those tests are skipped). For
each row, and for each builder the row applies to, at least one input is refused by
the builder, and the same receipt assembled by hand fails the CLI (exit 1 or 2).
For valid receipts built in the same tests the CLI finds that the recorded hash matches. The cases are a selection
of inputs per row, not every possible input.

The "Raises" column gives the exception for each row. Wrong types mostly raise
`TypeError` and values outside a rule raise `ValueError`; `issued_at` is the
exception, raising `ValueError` for any input outside its rule,
including one that is not a `str`.

Errors raised while canonicalizing the payload for hashing carry no check id.
`compute_integrity_hash` runs after the envelope checks (kind, agent_id, engine,
issued_at, payload type) and before the payload, chain and action_governed checks.
It raises
`TypeError` for a dict key that is not a `str` (including a non-`str` `scores`
label, e.g. `scores={7: 0.5}`) or a value with no canonical JSON form (for example a
`set`), and `ValueError` for a NaN or infinite float, a circular reference, or
nesting deeper than `MAX_DEPTH`. These messages describe the problem in plain words
without a `TV-` id.
Score ranges are not checked: on `telos/0.1-unsigned` the verifier imposes none.
`action_params` are only hashed (`action_params_hash` is
`compute_integrity_hash(action_params)`), so they are not held to the number domain.

## Native receipt byte integrity

A native-v2 receipt is the JSON Lines receipt format written by the TELOS fork of
[hermes-agent](https://github.com/TELOS-Labs-AI/hermes-agent) (one receipt per
line, each linked to its predecessor by hash). To try it with the wheel alone,
run this from an empty folder:

```bash
python3 -m telos_receipt.native <<'EOF'
{"receipts_base64":"eyJhcGlfcmVxdWVzdF9pZCI6ImRlbW8tcmVxdWVzdCIsImFyZ3MiOnsicGF0aCI6ImZpeHR1cmUudHh0In0sImNhbm9uaWNhbF9pbnB1dF9oYXNoIjoiOTk3NjdlYWZiOGRjZjg3YjllNWVhNTBhNTZlNmJkZTA0MTgyZmZhZmIzZWQ3YTU4ZGRiMjcxYjM4ZmMxMmM2ZSIsImNsYXNzaWZpY2F0aW9uIjp7ImFjdGlvbl90ZXh0IjoiUmVhZCBzeW50aGV0aWMgZml4dHVyZSIsImlzX2Nyb3NzX2dyb3VwIjpmYWxzZSwicmlza190aWVyIjoibG93IiwidG9vbF9ncm91cCI6ImZpbGVzeXN0ZW0ifSwiY29uZmlnX2hhc2giOiIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyIiwicGFfaGFzaCI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJwcmV2aW91c19yZWNlaXB0X2hhc2giOiIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIiwicHJvZmlsZV9pZCI6ImRlbW8tcHJvZmlsZSIsInJlY2VpcHRfaGFzaCI6IjhjM2FjNDExYTFkNzYzYjExYmM2MWE0ZDEyNjRhOTgxNmM1MzBhYjQyOTk4MWM2MDk0ZDAwOTIwNDRhYzc4M2QiLCJzY2hlbWFfdmVyc2lvbiI6InRlbG9zLm9wZXJhdGlvbmFsLnRvb2xfY2FsbC52MiIsInNjb3Jlcl9tb2RlbF9oYXNoIjoiMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMyIsInNjb3Jlcl92ZXJzaW9uIjoic3ludGhldGljLWZpeHR1cmUiLCJzZXNzaW9uX2lkIjoiZGVtby1zZXNzaW9uIiwidGFza19pZCI6ImRlbW8tdGFzayIsInRvb2xfY2FsbF9pZCI6ImRlbW8tY2FsbCIsInRvb2xfbmFtZSI6InJlYWRfZmlsZSIsInR1cm5faWQiOiJkZW1vLXR1cm4iLCJ2ZXJkaWN0Ijp7ImRlY2lzaW9uIjoiRVhFQ1VURSIsInNjb3JlIjowLjV9LCJ2ZXJkaWN0X2hhc2giOiI1YjdkNWU4ZTc4NTg0YTUyNGFiODdjMzE4ZDUyNmJmMjBlOTRjZjIyYzhmNjNiZmQ2NzYxN2Y2NWJmYzFlZTlmIiwidmVyc2lvbiI6Mn0K","expected_sha256":"f3ba0432cb1bd167ab07cf3c7d96ad1b488516024da1212cafbc579e32b966a6","start_previous":"0000000000000000000000000000000000000000000000000000000000000000"}
EOF
```

It prints one line of JSON whose `status` is `PASS`, and exits 0. The same request
is `tests/native-request.json` in the repository
(https://github.com/TELOS-Labs-AI/telos-receipt/blob/main/tests/native-request.json).

To use `verify_native_receipts`, install the native extra with `python3 -m pip install 'telos-receipt[native]'`.
Pass a JSON object with exactly these supported fields:

```python
from telos_receipt import verify_native_receipts

result = verify_native_receipts({
    "receipts_base64": "<base64-encoded native-v2 JSONL bytes>",
    "expected_sha256": "<64 lowercase hex characters over the JSONL bytes>",
    "start_previous": "<64 lowercase hex characters of the predecessor>",
})
```

The verifier compares the supplied byte pin, canonical input hash, verdict hash,
receipt hash and predecessor links for native-v2 receipts. `PASS` means these
byte-integrity comparisons succeeded for the supplied rows. `FAIL` reports a
mismatch. Malformed or incomplete inputs and missing optional dependencies return
`UNAVAILABLE`, never `PASS`; an invalid row prevents the whole load from passing.
Input is capped at 1 MiB, 32 rows and 64 KiB per row.

This check reports byte integrity. Any supplied signature remains unverified.
The check does not validate scores or content, establish authorship, authenticate
the caller-supplied predecessor, or demonstrate complete workflow coverage. A supplied
proof is reported as `PROOF_PRESENT_UNVERIFIED`; `signature_verified` stays false.
Anyone can create a new receipt with matching hashes, so byte integrity alone
does not establish authenticity.

`python3 -m telos_receipt.native` reads this request from standard input and emits
the same JSON result (exit 0 for `PASS`, 1 for `FAIL`, 2 for `UNAVAILABLE`).
`--help` prints its usage and exits 0. Run from a terminal with nothing piped in, it
prints its usage and exits 2; standard input that is closed, cannot be read, or is a non-blocking pipe with nothing
written yet does the same. Empty input that has ended is `UNAVAILABLE`, exit 2. On a non-blocking standard input, the
native command judges the bytes that have arrived and does not wait for the rest.
Vendored verifier attribution and the MIT permission notice are in `NOTICE`.

## Related TELOS packages

- [telos-mcp](https://github.com/TELOS-Labs-AI/telos-mcp): MCP server whose stub scorer mints receipts with this package.
- [telos-verify](https://github.com/TELOS-Labs-AI/telos-verify): offline command-line verifier for receipts, including signed versions.
