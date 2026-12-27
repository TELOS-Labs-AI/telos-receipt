# Changelog

## Unreleased

## 0.1.6

- 0.1.3, 0.1.4 and 0.1.5 were not uploaded to PyPI. An upgrade from 0.1.2 also brings the changes listed under those versions.

- `python -m telos_receipt --help` now says that exit 2 of `verify-receipt` can also mean `the file cannot be read, or the result cannot be written`. No other help text changes, and no match or no-match answer changes.

- README: the example with telos-verify names what it finds in an unsigned receipt, and no exit code for it.

- Tests: the job on GitHub first installs the package without extras, runs the README's envelope check there, and is red if any other package came with it. It then tests the installed package instead of the source folder and compares 110 results with telos-verify. One skipped or missing row in those tests, or in the tests of the installed files, of line endings and of the job itself, makes the job red.

- `.gitattributes` turns off Git's line-ending conversion for this repository. With `core.autocrlf=true` and no such file, a checkout changed the two bundled checkers, which are pinned by hash, and session checks then answered `UNAVAILABLE`. Attributes that a user sets in `.git/info/attributes` still come first.

## 0.1.5

- Help text for every command exits 2 with one line on standard error when it cannot be written: standard output closed, a broken pipe, not writable, or a full non-blocking pipe. Before, the help of the package command and of its two subcommands could exit 0 or 120 there. The help text itself is unchanged.

- A usage error exits 2 when standard error, or standard output, is closed, a broken pipe or not writable. Before, it could exit 120, or 1 on Python 3.10.

- With unbuffered output, an answer that did not fit in a non-blocking pipe or on a full disk was lost or cut off without an error, and the command exited as if it had been read. It now exits 2; the start of the line can still be on standard output. A stream that a Python caller puts in place of standard output is written as before.

- README: names what each command does when a standard stream fails, and that an exit 1 with no result line is not a verdict: for example, a folder given as standard input, output or error stops Python at start-up, before any package code runs.

- Tests: the exact-output rows use the line ending of the system, and rows that need a POSIX system, or Python 3.11 for session checks, are skipped by name.

- The stream cases were run on CPython 3.10, 3.11, 3.12, 3.14 and 3.15 on macOS; 3.15 had no cryptography package, so its native and session answers were `UNAVAILABLE`. Session checks need Python 3.11, so they are `UNAVAILABLE` on 3.10. No match or no-match answer changes.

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
