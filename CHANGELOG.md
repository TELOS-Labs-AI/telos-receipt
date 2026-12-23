# Changelog

## Unreleased

- README: a folder given as standard input, output or error makes Python stop at start-up with exit 1, before any package code runs; this is not a verdict. Not fixed: it happens before the package starts.

- Tested on CPython 3.11, 3.12, 3.14 and 3.15 on macOS; 3.13 and Linux were not tested, and a folder as input on Linux is untested. The cases tested: a receipt `integrity_hash` nested too deep, `NaN`, `Infinity` or too large for a float; a `--record` folder that cannot be looked at; native standard input that is closed, open for writing only, or an empty non-blocking pipe; standard output closed, a broken pipe or read-only, for every command and its help text; standard error closed, a broken pipe or read-only for a usage error, and closed for a refusal; the help text and usage errors also with unbuffered output. In each tested case the command ends with a documented exit code and no Python traceback. No match or no-match answer changes.

- `verify-receipt` always prints strict JSON. An `integrity_hash` that is nested too deep to print, or is `NaN`, `Infinity` or a number too large for a float, is echoed as `null` in `stated_integrity_hash`. The answer stays `"match":false` with exit 1.

- The session command refuses a `--record` folder it cannot look at (a name too long, or inside a folder it may not open) with exit 2 and one line, on each Python tested.

- `telos_receipt.native` reads standard input that is closed, cannot be read, or is a non-blocking pipe with nothing written yet as empty input: `UNAVAILABLE`, exit 2.

- Every command, and its help output, exits 2 with one line on standard error when standard output is closed, a broken pipe, or not writable. A result nobody could read never exits 0 or 1. A usage error exits 2 when standard error is closed, a broken pipe or not writable. A closed standard error no longer changes the exit code.

## 0.1.4

- Add `python -m telos_receipt` with `verify-receipt FILE` and `verify-session FILE [--record DIR]`. Each calls the existing function and prints its result. `verify-receipt` first refuses a repeated key or another `receipt_version`, before that call. What either function accepts or refuses is unchanged.

- `python -m telos_receipt.native --help` prints usage and exits 0 without reading standard input. Run from a terminal, or with standard input closed or unreadable, it prints usage and exits 2. Other input gives the same result as before, except a repeated key or input nested too deep (both below).

- README: a native sample that runs with the wheel alone, full links for repository files, what a `verify_receipt` match covers and every key it returns, what `verify_session` checks, and the Python and `cryptography` versions for each extra.

- `verify-receipt` exits 1, with one `"match":false` line, for anything it read that is not one receipt: not JSON, not an object, cut off, bytes that are not text, nested too deep, or a repeated key. Exit 2 is kept for a file that cannot be read: missing, not allowed, a folder, or over the size limit. `--help` and the README say what exit 1 means.

- A repeated key at any depth is refused, also inside a list. Names are compared after decoding, so `"\u0061"` and `"a"` are the same key. The reason names the key.

- `python -m telos_receipt.native` answers `UNAVAILABLE` with the problem `REPEATED_KEY` for a repeated key, and `UNAVAILABLE` for input nested too deep, with exit 2 and no traceback.

- Named pipes and device files are refused as a file, with exit 2 and no wait. This covers the receipt, the session file and each Record file. `/dev/stdin` is refused the same way.

- A missing Record file is named on standard error (`not found: PATH`) beside the checker's lines.

- A Record file over the size limit now gives the same answer as `verify_session` instead of stopping the command.

- `verify-receipt` exits 1 when `receipt_version` is missing or is not exactly `telos/0.1-unsigned`, before the hash is compared. The line says the command checks `telos/0.1-unsigned` receipts only and points to telos-verify. `verify_receipt()` is unchanged and still checks the payload hash alone.

- Files are opened where the system has no `O_NONBLOCK`, and in binary mode where the system has `O_BINARY`.

- README: the first example prints `match=True signature_verified=False`, and a sentence warns that plain `json.load` keeps the last of two equal keys.

## 0.1.3

- Add `verify_session` to check a TES session download offline with published Record of Trust files. Records at commissioning row 97 or later must carry valid Ed25519 and SLH-DSA-SHA2-128s signatures; earlier records keep their original checks.

- `verify_session` checks sessions signed after the second published change of purpose. The checker now holds an ordered list of those changes and applies each one from its own row onward. Earlier sessions keep their results.

- `verify_session` checks the answer readings a record carries against the rows the record says they came from. A match adds the line `PASS: ANSWER READINGS MATCH RECORDED ROWS`. A mismatch is refused with `ANSWER_ROW`, `ANSWER_LINK` or `ANSWER_VALUE`. A turn answered directly may now carry a reading.

- The session checker reads three fields on a recorded answer attempt. `lead_screen` marks an attempt that failed the opening-sentence screen. `reason` may say only that a second draft did not fit. `quote_miss` gives the source, hash and lengths for a quote that was not found in its source. A record that uses any of them in another form is refused.

- The receipt builders refuse an `issued_at` that cannot exist, such as `2026-02-30` or hour 24, as telos-verify does. Version 0.1.2 checked only the format.

- `verify_receipt` directs users who pass a TES signed-session download to the session verification guide. The envelope check still returns `match: false`.

- `verify_receipt` reports a digest mismatch without attributing it to a change in the payload. The README clarifies native signature coverage and links to the unsigned receipt format and TES session verification guide.

## 0.1.2

- `build_receipt` and `build_action_receipt` refuse inputs telos-verify fails on `telos/0.1-unsigned`: verdicts outside `ACTION_VERDICTS`, numbers outside the canonical domain, empty `pa_id` or score labels, unpaired surrogates (a surrogate pair is accepted), `issued_at` not in RFC 3339 date-time format (a format check; calendar values are not validated), non-`str` envelope members. Errors name the verifier check id. New public names `ACTION_VERDICTS`, `MAX_SAFE_INT`. `compute_integrity_hash` and `verify_receipt` are unchanged.
- README: install section; telos-verify named as the verifier (the old link to a non-public repository is removed); the float rule no longer claims ECMAScript equivalence; signing is described as a separate contract version; native-v2 receipts are identified.

## 0.1.1

- Add optional `verify_native_receipts` and `telos_receipt.native` for native-v2 byte integrity (`pip install telos-receipt[native]`).
- Compare supplied bytes, native hashes and predecessor links; signatures, scores and content remain unverified.
- Vendor the MIT-licensed verifier with portable imports, source pins and attribution. Missing native dependencies return `UNAVAILABLE`.
- Preserve the unsigned envelope API and development extra.
