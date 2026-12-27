import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

session_python = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")

ROOT = Path(__file__).resolve().parent.parent
posix = pytest.mark.skipif(os.name != "posix", reason="needs a POSIX system")


def run(args, cwd, **kw):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    return subprocess.run([sys.executable, *args], cwd=cwd, env=env, capture_output=True, timeout=60, **kw)


def shown(text):
    return text.replace("\n", os.linesep).encode()


def test_package_help_names_both_commands(tmp_path):
    result = run(["-m", "telos_receipt", "--help"], tmp_path)
    assert result.returncode == 0
    assert b"verify-receipt" in result.stdout and b"verify-session" in result.stdout


def test_verify_receipt_exit_codes(tmp_path):
    from telos_receipt import build_receipt
    receipt = build_receipt("note", {"v": 1}, "a", issued_at="2026-01-01T00:00:00Z")
    (tmp_path / "good.json").write_text(json.dumps(receipt))
    receipt["payload"]["v"] = 2
    (tmp_path / "bad.json").write_text(json.dumps(receipt))
    (tmp_path / "text.txt").write_text("TES-SESSION-BUNDLE/2\nbody")
    assert run(["-m", "telos_receipt", "verify-receipt", "good.json"], tmp_path).returncode == 0
    assert run(["-m", "telos_receipt", "verify-receipt", "bad.json"], tmp_path).returncode == 1
    guided = run(["-m", "telos_receipt", "verify-receipt", "text.txt"], tmp_path)
    assert guided.returncode == 1 and b"verify-steps" in guided.stdout
    assert run(["-m", "telos_receipt", "verify-receipt", "missing.json"], tmp_path).returncode == 2


def test_native_help_does_not_read_stdin(tmp_path):
    proc = subprocess.Popen([sys.executable, "-m", "telos_receipt.native", "--help"], cwd=tmp_path,
                            env={**os.environ, "PYTHONPATH": str(ROOT)}, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert proc.wait(timeout=20) == 0
    finally:
        proc.kill()
        proc.stdin.close()
    assert b"usage:" in proc.stdout.read()


@posix
def test_native_on_a_terminal_prints_usage(tmp_path):
    import pty
    master, slave = pty.openpty()
    try:
        result = run(["-m", "telos_receipt.native"], tmp_path, stdin=slave)
    finally:
        os.close(master)
        os.close(slave)
    assert result.returncode == 2 and result.stdout == b"" and b"usage:" in result.stderr


def test_native_piped_request_still_passes(tmp_path):
    result = run(["-m", "telos_receipt.native"], tmp_path, input=(ROOT / "tests" / "native-request.json").read_bytes())
    assert result.returncode == 0 and json.loads(result.stdout)["status"] == "PASS"


FIXTURE = ROOT / "tests" / "fixtures" / "signed-session"
SAMPLE = FIXTURE / "tes-signed-sample.txt"
RECORD = ("ROOT-KEY.md", "entries/commissioning/15.json", "entries/commissioning/18.json",
          "entries/commissioning/19.json", "trust/slh-dsa/witness-enrollment.json")
FIRST = b"PASS: BUNDLE PAYLOAD MATCHES RECORDED DIGEST"
WIRE_LIMIT = 4000000
FILE_LIMIT = 512000


def record_copy(tmp_path):
    dest = tmp_path / "record"
    for name in RECORD:
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIXTURE / name, dest / name)
    return dest


def verify_session(tmp_path, *args):
    return run(["-m", "telos_receipt", "verify-session", *args], tmp_path)


def verify_receipt(tmp_path, *args):
    return run(["-m", "telos_receipt", "verify-receipt", *args], tmp_path)


def first_line(out):
    return out.splitlines()[0] if out else b""


def assert_refused(result, *parts):
    assert result.returncode == 2, result.stdout[:200]
    assert result.stdout == b""
    lines = result.stderr.splitlines()
    assert len(lines) == 1, result.stderr
    for part in parts:
        assert part in lines[0], lines[0]


def assert_checked(result, wire, files):
    from telos_receipt.session import verify_session as direct
    expected = direct(wire, files)
    assert result.stderr == b""
    assert result.returncode == expected["exit_code"]
    assert result.stdout == shown("".join(line + "\n" for line in expected["lines"]))


def record_files(record):
    return {name: (record / name).read_bytes() for name in RECORD if (record / name).is_file()}


def assert_passes(tmp_path, record):
    good = verify_session(tmp_path, str(SAMPLE), "--record", str(record))
    assert (good.returncode, first_line(good.stdout), good.stderr) == (0, FIRST, b"")


@session_python
def test_verify_session_runs_with_and_without_record(tmp_path):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    bare = verify_session(tmp_path, str(SAMPLE))
    assert (bare.returncode, first_line(bare.stdout)) == (2, FIRST)
    assert b"UNAVAILABLE: IO" in bare.stdout
    lines = SAMPLE.read_bytes().split(b"\n")
    lines[1] = b"sha256:" + b"0" * 64
    (tmp_path / "edited.txt").write_bytes(b"\n".join(lines))
    for extra in ((), ("--record", str(record))):
        edited = verify_session(tmp_path, "edited.txt", *extra)
        assert edited.returncode == 1 and first_line(edited.stdout).startswith(b"REASON: "), edited.stdout[:200]
        assert b"FAIL: BUNDLE PAYLOAD MATCHES RECORDED DIGEST" in edited.stdout


def test_verify_receipt_prints_the_result_first(tmp_path):
    from telos_receipt import build_receipt
    receipt = build_receipt("note", {"v": 1}, "a", issued_at="2026-01-01T00:00:00Z")
    (tmp_path / "good.json").write_text(json.dumps(receipt))
    receipt["payload"]["v"] = 2
    (tmp_path / "bad.json").write_text(json.dumps(receipt))
    good, bad = verify_receipt(tmp_path, "good.json"), verify_receipt(tmp_path, "bad.json")
    assert good.returncode == 0 and json.loads(first_line(good.stdout))["match"] is True
    assert bad.returncode == 1 and json.loads(first_line(bad.stdout))["match"] is False


@session_python
def test_session_file_over_wire_limit_is_too_large(tmp_path):
    assert_passes(tmp_path, record_copy(tmp_path))
    (tmp_path / "big.txt").write_bytes(SAMPLE.read_bytes().ljust(WIRE_LIMIT + 1, b"x"))
    assert_refused(verify_session(tmp_path, "big.txt"), b"big.txt", b"too large")
    assert_refused(verify_session(tmp_path, "big.txt", "--record", str(tmp_path / "record")), b"too large")
    edge = SAMPLE.read_bytes().ljust(WIRE_LIMIT, b"x")
    (tmp_path / "edge.txt").write_bytes(edge)
    assert_checked(verify_session(tmp_path, "edge.txt"), edge, None)


def test_receipt_file_over_wire_limit_is_too_large(tmp_path):
    (tmp_path / "big.json").write_bytes(b" " * (WIRE_LIMIT + 1))
    assert_refused(verify_receipt(tmp_path, "big.json"), b"big.json", b"too large")
    (tmp_path / "edge.json").write_bytes(b" " * WIRE_LIMIT)
    edge = verify_receipt(tmp_path, "edge.json")
    assert edge.returncode == 1 and json.loads(first_line(edge.stdout))["match"] is False


@pytest.mark.parametrize("name", RECORD)
@pytest.mark.parametrize("size", [FILE_LIMIT, FILE_LIMIT + 1, 2 * FILE_LIMIT])
@session_python
def test_record_file_at_or_over_file_limit_gives_the_checker_answer(tmp_path, name, size):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    raw = (record / name).read_bytes()
    (record / name).write_bytes(raw.ljust(size, b" "))
    assert_checked(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), SAMPLE.read_bytes(), record_files(record))


@pytest.mark.parametrize("name", RECORD)
@posix
@session_python
def test_unreadable_record_file_exits_2_with_one_line(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).chmod(0)
    try:
        assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), name.encode(), b"cannot read")
    finally:
        (record / name).chmod(0o644)


@pytest.mark.parametrize("command", ["verify-session", "verify-receipt"])
@posix
def test_unreadable_missing_or_folder_input_exits_2_with_one_line(tmp_path, command):
    shutil.copyfile(SAMPLE, tmp_path / "shut.txt")
    (tmp_path / "shut.txt").chmod(0)
    (tmp_path / "folder").mkdir()
    try:
        for name in ("shut.txt", "missing.txt", "folder"):
            assert_refused(run(["-m", "telos_receipt", command, name], tmp_path), name.encode(), b"cannot read")
    finally:
        (tmp_path / "shut.txt").chmod(0o644)


@pytest.mark.parametrize("name", RECORD)
@posix
@session_python
def test_record_name_that_is_a_folder_exits_2(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).unlink()
    (record / name).mkdir()
    assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), name.encode(), b"not a file")


@session_python
def test_record_that_is_not_a_folder_exits_2(tmp_path):
    assert_passes(tmp_path, record_copy(tmp_path))
    (tmp_path / "plain").write_bytes(b"x")
    for where in ("plain", "nowhere"):
        assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", where), where.encode(), b"not a folder")


@pytest.mark.parametrize("name", RECORD)
@session_python
def test_missing_or_empty_record_file_reaches_the_checker(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).write_bytes(b"")
    assert_checked(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), SAMPLE.read_bytes(), record_files(record))


def test_empty_session_file_reaches_the_checker(tmp_path):
    (tmp_path / "empty.txt").write_bytes(b"")
    assert_checked(verify_session(tmp_path, "empty.txt"), b"", None)
    assert_checked(verify_session(tmp_path, "empty.txt", "--record", str(record_copy(tmp_path))), b"", record_files(tmp_path / "record"))


@pytest.mark.parametrize("folder", ["", "entries", "entries/commissioning", "trust/slh-dsa"])
@posix
@session_python
def test_unreadable_record_folder_exits_2_with_one_line(tmp_path, folder):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / folder).chmod(0)
    try:
        assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), b"cannot read")
    finally:
        (record / folder).chmod(0o755)


def test_empty_receipt_file_reaches_the_checker(tmp_path):
    from telos_receipt import verify_receipt as direct
    (tmp_path / "empty.json").write_bytes(b"")
    result = verify_receipt(tmp_path, "empty.json")
    expected = direct(b"")
    assert result.stderr == b"" and result.returncode == (0 if expected["match"] else 1)
    assert json.loads(first_line(result.stdout)) == expected


@pytest.mark.parametrize("name", RECORD)
@session_python
def test_missing_record_file_is_named_beside_the_checker_lines(tmp_path, name):
    from telos_receipt.session import verify_session as direct
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).unlink()
    result = verify_session(tmp_path, str(SAMPLE), "--record", str(record))
    expected = direct(SAMPLE.read_bytes(), record_files(record))
    assert result.returncode == expected["exit_code"]
    assert result.stdout == shown("".join(line + "\n" for line in expected["lines"]))
    if expected["reason"] == "IO":
        assert result.stderr.splitlines() == [b"not found: " + str(record / name).encode()]
    else:
        assert result.stderr == b""


@session_python
def test_every_missing_record_file_is_named(tmp_path):
    record = record_copy(tmp_path)
    for name in RECORD[1:4]:
        (record / name).unlink()
    result = verify_session(tmp_path, str(SAMPLE), "--record", str(record))
    assert result.returncode == 2 and b"UNAVAILABLE: IO" in result.stdout
    assert result.stderr.splitlines() == [b"not found: " + str(record / name).encode() for name in RECORD[1:4]]


def bounded(args, cwd, **kw):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    try:
        return subprocess.run([sys.executable, *args], cwd=cwd, env=env, capture_output=True, timeout=20, **kw)
    except subprocess.TimeoutExpired:
        pytest.fail("waited on %s" % (args,))


@pytest.mark.parametrize("command", ["verify-receipt", "verify-session"])
@posix
def test_named_pipe_with_no_writer_as_the_file_exits_2_without_waiting(tmp_path, command):
    shutil.copyfile(SAMPLE, tmp_path / "good.txt")
    good = bounded(["-m", "telos_receipt", command, "good.txt"], tmp_path)
    assert good.returncode in (1, 2) and good.stdout
    os.mkfifo(tmp_path / "pipe")
    assert_refused(bounded(["-m", "telos_receipt", command, "pipe"], tmp_path), b"pipe", b"not a file")


@pytest.mark.parametrize("name", RECORD)
@posix
@session_python
def test_named_pipe_with_no_writer_as_a_record_file_exits_2_without_waiting(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).unlink()
    os.mkfifo(record / name)
    assert_refused(bounded(["-m", "telos_receipt", "verify-session", str(SAMPLE), "--record", str(record)], tmp_path),
                   name.encode(), b"not a file")


@posix
def test_device_file_is_not_read_as_a_file(tmp_path):
    for command in ("verify-receipt", "verify-session"):
        assert_refused(bounded(["-m", "telos_receipt", command, "/dev/zero"], tmp_path), b"/dev/zero", b"not a file")


@pytest.mark.parametrize("depth", [10, 100000, WIRE_LIMIT // 2 - 100])
def test_nested_receipt_never_ends_in_a_traceback(tmp_path, depth):
    (tmp_path / "deep.json").write_bytes(b'{"payload":' + b"[" * depth + b"1" + b"]" * depth + b',"integrity_hash":"x"}')
    (tmp_path / "flat.json").write_bytes(b"[" * depth)
    for name in ("deep.json", "flat.json"):
        result = verify_receipt(tmp_path, name)
        assert b"Traceback" not in result.stderr and result.stderr == b"", result.stderr[-300:]
        assert result.returncode == 1 and result.stdout.count(b"\n") == 1
        assert json.loads(result.stdout)["match"] is False


@pytest.mark.parametrize("depth", [10, 100000, 700000])
def test_nested_native_request_is_unavailable_without_a_traceback(tmp_path, depth):
    request = json.loads((ROOT / "tests" / "native-request.json").read_bytes())
    del request["expected_sha256"]
    tail = b',"expected_sha256":' + b"[" * depth + b"]" * depth + b"}"
    for raw in (json.dumps(request)[:-1].encode() + tail, b"[" * depth):
        result = run(["-m", "telos_receipt.native"], tmp_path, input=raw)
        assert b"Traceback" not in result.stderr and result.stderr == b"", result.stderr[-300:]
        assert result.returncode == 2 and json.loads(result.stdout)["status"] == "UNAVAILABLE"


def receipt_texts():
    from telos_receipt import build_receipt
    good = build_receipt("note", {"amount": 9000}, "a", issued_at="2026-01-01T00:00:00Z")
    text = json.dumps(good)
    assert text.count('"payload": ') == 1 and text.count('{"amount": 9000}') == 1
    outer = text.replace('"payload": ', '"payload": {"amount": 10}, "payload": ', 1)
    inner = text.replace('{"amount": 9000}', '{"amount": 10, "amount": 9000}', 1)
    escaped_outer = text.replace('"payload": ', '"payload": {"amount": 10}, "\\u0070ayload": ', 1)
    escaped_inner = text.replace('{"amount": 9000}', '{"amount": 10, "\\u0061mount": 9000}', 1)
    in_list = text.replace('{"amount": 9000}', '{"amount": [{"k": 1, "k": 2}]}', 1)
    return text.encode(), {
        "not-json": b"not json", "list": b"[1]", "cut-off": b'{"payload":', "bad-bytes": b"\xff\xfe\xfd",
        "deep": b"[" * 200000, "repeated-outer": outer.encode(), "repeated-inner": inner.encode(),
        "repeated-escaped-outer": escaped_outer.encode(), "repeated-escaped-inner": escaped_inner.encode(),
        "repeated-in-list": in_list.encode()}


def test_every_kind_of_not_a_receipt_gives_the_one_named_exit_code(tmp_path):
    from telos_receipt.__main__ import NO_MATCH
    assert NO_MATCH == 1
    good, rows = receipt_texts()
    (tmp_path / "good.json").write_bytes(good)
    first = verify_receipt(tmp_path, "good.json")
    assert first.returncode == 0 and json.loads(first.stdout)["match"] is True
    shape = set(json.loads(first.stdout))
    for name, raw in rows.items():
        (tmp_path / name).write_bytes(raw)
        result = verify_receipt(tmp_path, name)
        assert (name, result.returncode, result.stderr) == (name, NO_MATCH, b""), result.stderr[-300:]
        assert result.stdout.count(b"\n") == 1
        answer = json.loads(result.stdout)
        assert set(answer) == shape and answer["match"] is False and answer["signature_verified"] is False


@pytest.mark.parametrize("name,key", [("repeated-outer", "payload"), ("repeated-inner", "amount"),
                                      ("repeated-escaped-outer", "payload"), ("repeated-escaped-inner", "amount"),
                                      ("repeated-in-list", "k")])
def test_repeated_key_is_named_in_the_reason(tmp_path, name, key):
    good, rows = receipt_texts()
    (tmp_path / "r.json").write_bytes(rows[name])
    reason = json.loads(verify_receipt(tmp_path, "r.json").stdout)["reason"]
    assert reason == "repeated key: " + json.dumps(key)


def native_texts():
    text = (ROOT / "tests" / "native-request.json").read_text()
    request = json.loads(text)
    flat = json.dumps(request)
    pin = '"expected_sha256": ' + json.dumps(request["expected_sha256"])
    assert flat.count(pin) == 1
    outer = flat.replace(pin, '"expected_sha256": "' + "0" * 64 + '", ' + pin, 1)
    inner = flat.replace(pin, '"expected_sha256": {"a": 1, "a": 2}', 1)
    return flat.encode(), {
        "not-json": b"not json", "list": b"[1]", "cut-off": b'{"receipts_base64":', "bad-bytes": b"\xff\xfe\xfd",
        "deep": b"[" * 200000, "repeated-outer": outer.encode(), "repeated-inner": inner.encode()}


def test_every_kind_of_bad_native_request_is_unavailable(tmp_path):
    good, rows = native_texts()
    first = run(["-m", "telos_receipt.native"], tmp_path, input=good)
    assert first.returncode == 0 and json.loads(first.stdout)["status"] == "PASS"
    for name, raw in rows.items():
        result = run(["-m", "telos_receipt.native"], tmp_path, input=raw)
        assert (name, result.returncode) == (name, 2) and b"Traceback" not in result.stderr, result.stderr[-300:]
        assert result.stdout.count(b"\n") == 1 and json.loads(result.stdout)["status"] == "UNAVAILABLE"


@pytest.mark.parametrize("name,key", [("repeated-outer", "expected_sha256"), ("repeated-inner", "a")])
def test_repeated_key_in_a_native_request_is_named(tmp_path, name, key):
    good, rows = native_texts()
    result = run(["-m", "telos_receipt.native"], tmp_path, input=rows[name])
    assert json.loads(result.stdout)["problems"] == ["REPEATED_KEY"]
    assert result.stderr.splitlines() == [b"repeated key: " + json.dumps(key).encode()]


def test_help_says_what_exit_1_means(tmp_path):
    result = run(["-m", "telos_receipt", "--help"], tmp_path)
    assert "exit 1: does not match, or is not a receipt" in " ".join(result.stdout.decode().split())


def test_help_says_both_meanings_of_exit_2(tmp_path):
    result = run(["-m", "telos_receipt", "--help"], tmp_path)
    assert "exit 2: the file cannot be read, or the result cannot be written verify-session" in " ".join(result.stdout.decode().split())


def stand_in(cwd, prelude, args):
    code = "import os, runpy, sys\n" + prelude + "sys.argv = ['telos_receipt'] + %r\n" % (args,)
    code += "runpy.run_module('telos_receipt', run_name='__main__')\n"
    return run(["-c", code], cwd)


NO_NONBLOCK = "vars(os).pop('O_NONBLOCK', None)\n"


def receipt_and_session_inputs(tmp_path):
    from telos_receipt import build_receipt
    receipt = build_receipt("note", {"v": 1}, "a", issued_at="2026-01-01T00:00:00Z")
    (tmp_path / "good.json").write_text(json.dumps(receipt))
    record_copy(tmp_path)
    return [["verify-receipt", "good.json"], ["verify-session", str(SAMPLE)],
            ["verify-session", str(SAMPLE), "--record", "record"]]


def test_commands_read_files_where_the_system_has_no_nonblocking_open(tmp_path):
    for args in receipt_and_session_inputs(tmp_path):
        normal = run(["-m", "telos_receipt", *args], tmp_path)
        plain = stand_in(tmp_path, NO_NONBLOCK, args)
        assert normal.stdout and b"Traceback" not in plain.stderr, plain.stderr[-300:]
        assert (plain.returncode, plain.stdout, plain.stderr) == (normal.returncode, normal.stdout, normal.stderr)
    for command in ("verify-receipt", "verify-session"):
        assert_refused(stand_in(tmp_path, NO_NONBLOCK, [command, "missing.txt"]), b"missing.txt", b"cannot read")


BINARY = (
    "os.O_BINARY = 1 << 30\n"
    "real = os.open\n"
    "def spy(path, flags, *a, **k):\n"
    "    sys.stderr.write('opened %s %d\\n' % (os.path.basename(path), flags & os.O_BINARY))\n"
    "    return real(path, flags & ~os.O_BINARY, *a, **k)\n"
    "os.open = spy\n"
)


def test_commands_open_files_in_binary_mode_where_the_system_has_one(tmp_path):
    for args in receipt_and_session_inputs(tmp_path):
        normal = run(["-m", "telos_receipt", *args], tmp_path)
        spied = stand_in(tmp_path, BINARY, args)
        lines = spied.stderr.splitlines()
        assert lines and all(line.startswith(b"opened ") for line in lines), spied.stderr[-300:]
        opened = [line for line in lines if not line.split()[1].endswith(b".py")]
        assert opened and all(line.endswith(b" %d" % (1 << 30)) for line in opened), opened
        assert (spied.returncode, spied.stdout) == (normal.returncode, normal.stdout)


VERSION_LINE = "this command checks telos/0.1-unsigned receipts only; use telos-verify for any other receipt_version"


def version_receipts():
    from telos_receipt import build_receipt, compute_integrity_hash
    good = build_receipt("note", {"amount": 9000}, "a", issued_at="2026-01-01T00:00:00Z")
    missing = {k: v for k, v in good.items() if k != "receipt_version"}
    inside = {"amount": 9000, "receipt_version": good["receipt_version"]}
    made_up_02 = {
        "receipt_version": "telos/0.2-ed25519", "kind": "note", "agent_id": "a", "payload": good["payload"],
        "issued_at": "2026-01-01T00:00:00.000000Z", "integrity_hash": good["integrity_hash"],
        "covered_fields": good["covered_fields"], "signing_status": "ed25519_signed",
        "signature": {"algorithm": "ed25519", "covers": "integrity_hash", "public_key": "A" * 44, "value": "A" * 88},
        "engine": "made-up test fixture"}
    rows = {name: {**good, "receipt_version": value} for name, value in (
        ("9.9-signed", "telos/9.9-signed"), ("number", 42), ("null", None),
        ("trailing-space", "telos/0.1-unsigned "), ("other-case", "TELOS/0.1-unsigned"))}
    rows["made-up-0.2-ed25519"] = made_up_02
    rows["missing"] = missing
    rows["inside-payload-only"] = {**missing, "payload": inside, "integrity_hash": compute_integrity_hash(inside)}
    return good, rows


VERSION_ROWS = ["9.9-signed", "made-up-0.2-ed25519", "missing", "number", "null", "trailing-space", "other-case",
                "inside-payload-only"]


@pytest.mark.parametrize("name", VERSION_ROWS)
def test_receipt_of_another_version_exits_1_beside_the_good_one(tmp_path, name):
    from telos_receipt import verify_receipt as direct
    good, rows = version_receipts()
    (tmp_path / "good.json").write_text(json.dumps(good))
    (tmp_path / "other.json").write_text(json.dumps(rows[name]))
    first = verify_receipt(tmp_path, "good.json")
    assert (first.returncode, first.stderr) == (0, b"")
    assert first.stdout == shown(json.dumps(direct(good), sort_keys=True, separators=(",", ":")) + "\n")
    assert direct(rows[name])["match"] is True
    result = verify_receipt(tmp_path, "other.json")
    assert (result.returncode, result.stderr, result.stdout.count(b"\n")) == (1, b"", 1), result.stdout
    line = json.loads(result.stdout)
    assert line["match"] is False and line["reason"] == VERSION_LINE
    assert "telos/0.1-unsigned" in line["reason"] and "telos-verify" in line["reason"]
    value = rows[name].get("receipt_version")
    if value is not None and name != "trailing-space":
        assert json.dumps(value).encode() not in result.stdout and str(value).encode() not in result.stdout


def test_version_is_refused_before_the_hash_is_compared(tmp_path):
    good, rows = version_receipts()
    changed = {**rows["9.9-signed"], "payload": {"amount": 1}}
    (tmp_path / "good.json").write_text(json.dumps(good))
    (tmp_path / "changed.json").write_text(json.dumps(changed))
    assert verify_receipt(tmp_path, "good.json").returncode == 0
    result = verify_receipt(tmp_path, "changed.json")
    assert result.returncode == 1 and json.loads(result.stdout)["reason"] == VERSION_LINE


def write_good_receipt(tmp_path):
    from telos_receipt import build_receipt
    receipt = build_receipt("note", {"v": 1}, "a", issued_at="2026-01-01T00:00:00Z")
    (tmp_path / "good.json").write_text(json.dumps(receipt))


def assert_good_receipt_exits_0(tmp_path):
    write_good_receipt(tmp_path)
    good = verify_receipt(tmp_path, "good.json")
    assert (good.returncode, good.stderr) == (0, b"") and json.loads(good.stdout)["match"] is True


def words(raw):
    return " ".join(raw.decode().split())


def built(payload):
    from telos_receipt import build_receipt
    try:
        return build_receipt("note", payload, "a", issued_at="2026-01-01T00:00:00Z")
    except ValueError as e:
        return str(e)


def test_builder_takes_two_keys_and_refuses_a_key_that_sorts_differently_once_parsed(tmp_path):
    good = built({"b": 1, "\ud83d\ude00": 2})
    assert type(good) is dict, good
    (tmp_path / "two.json").write_text(json.dumps(good))
    result = verify_receipt(tmp_path, "two.json")
    assert (result.returncode, result.stderr) == (0, b"") and json.loads(result.stdout)["match"] is True
    refused = built({"\uffff": 1, "\ud83d\ude00": 2})
    assert type(refused) is str and refused.startswith("TV-HASH-004"), refused


def test_no_command_is_a_usage_error_with_exit_2(tmp_path):
    assert_good_receipt_exits_0(tmp_path)
    result = run(["-m", "telos_receipt"], tmp_path)
    assert result.returncode == 2, result.stderr[-200:]
    assert result.stdout == b""
    last = result.stderr.splitlines()[-1]
    assert last == b"python -m telos_receipt: error: the following arguments are required: COMMAND"


def test_help_describes_verify_session_and_its_record_option(tmp_path):
    assert_good_receipt_exits_0(tmp_path)
    top = run(["-m", "telos_receipt", "--help"], tmp_path)
    assert (top.returncode, top.stderr) == (0, b"")
    assert "verify-session check a TES session download; exit code as verify_session" in words(top.stdout)
    session = verify_session(tmp_path, "--help")
    assert (session.returncode, session.stderr) == (0, b"")
    assert "--record DIR" in words(session.stdout)
    assert "folder holding the Record of Trust files" in words(session.stdout)
    bare = verify_session(tmp_path, str(SAMPLE), "--record")
    assert (bare.returncode, bare.stdout) == (2, b"")


def test_two_repeated_keys_name_the_first(tmp_path):
    assert_good_receipt_exits_0(tmp_path)
    (tmp_path / "two.json").write_bytes(b'{"x": 1, "x": 2, "y": 1, "y": 2}')
    result = verify_receipt(tmp_path, "two.json")
    assert (result.returncode, result.stderr) == (1, b"")
    assert json.loads(result.stdout)["reason"] == 'repeated key: "x"'


def test_two_repeated_keys_in_a_native_request_name_the_first(tmp_path):
    good, _ = native_texts()
    first = run(["-m", "telos_receipt.native"], tmp_path, input=good)
    assert (first.returncode, first.stderr) == (0, b"")
    result = run(["-m", "telos_receipt.native"], tmp_path, input=b'{"x": 1, "x": 2, "y": 1, "y": 2}')
    assert result.returncode == 2 and json.loads(result.stdout)["problems"] == ["REPEATED_KEY"]
    assert result.stderr == shown('repeated key: "x"\n')


def test_refusal_ends_its_line(tmp_path):
    assert_good_receipt_exits_0(tmp_path)
    result = verify_receipt(tmp_path, "missing.json")
    assert (result.returncode, result.stdout) == (2, b"")
    assert result.stderr.endswith(b"\n") and result.stderr.count(b"\n") == 1, result.stderr


def test_native_short_help_exits_0_beside_a_request_that_is_read(tmp_path):
    good, _ = native_texts()
    first = run(["-m", "telos_receipt.native"], tmp_path, input=good)
    assert first.returncode == 0 and json.loads(first.stdout)["status"] == "PASS"
    empty = run(["-m", "telos_receipt.native"], tmp_path, input=b"")
    assert empty.returncode == 2 and json.loads(empty.stdout)["status"] == "UNAVAILABLE"
    result = run(["-m", "telos_receipt.native", "-h"], tmp_path, input=b"")
    assert (result.returncode, result.stderr) == (0, b""), result.stdout[-200:]
    assert result.stdout.startswith(b"usage: python -m telos_receipt.native")


def native_exit_value(cwd, *args, **kw):
    code = ("import runpy, sys\n"
            "sys.argv = ['telos_receipt.native', *sys.argv[1:]]\n"
            "try:\n"
            "    runpy.run_module('telos_receipt.native', run_name='__main__')\n"
            "except SystemExit as e:\n"
            "    sys.stderr.write(repr(e.code))\n"
            "    raise\n")
    result = run(["-c", code, *args], cwd, **kw)
    return result.returncode, result.stderr


def test_native_command_ends_with_a_number_after_help(tmp_path):
    good, _ = native_texts()
    assert native_exit_value(tmp_path, input=good) == (0, b"0")
    assert native_exit_value(tmp_path, input=b"") == (2, b"2")
    assert native_exit_value(tmp_path, "--help", input=b"") == (0, b"0")


def test_native_reads_its_input_when_its_own_name_is_a_help_flag(tmp_path):
    import base64
    good, _ = native_texts()
    request = json.loads(good)
    changed = base64.b64encode(base64.b64decode(request["receipts_base64"]) + b" ").decode()
    tampered = json.dumps({**request, "receipts_base64": changed}).encode()
    usage = run(["-m", "telos_receipt.native", "-h"], tmp_path, input=tampered)
    assert (usage.returncode, usage.stderr) == (0, b"") and usage.stdout.startswith(b"usage: ")
    seen = []
    for name in ("-h", "--help"):
        (tmp_path / name).write_text("import runpy, sys\nsys.stderr.write(sys.argv[0])\n"
                                     "runpy.run_module('telos_receipt.native', run_name='__main__')\n")
        for sent in (b"", tampered, good):
            result = run(["--", name], tmp_path, input=sent)
            status = json.loads(result.stdout)["status"] if result.stdout.startswith(b"{") else "USAGE"
            seen.append((result.stderr.decode(), result.returncode, status))
    assert seen == [("-h", 2, "UNAVAILABLE"), ("-h", 1, "FAIL"), ("-h", 0, "PASS"),
                    ("--help", 2, "UNAVAILABLE"), ("--help", 1, "FAIL"), ("--help", 0, "PASS")]


def test_this_file_loads_where_there_is_no_pty_module(tmp_path):
    for hide in ("", "sys.modules['pty'] = None\n"):
        code = "import sys\n%ssys.path.insert(0, %r)\nimport test_command_line\n" % (hide, str(ROOT / "tests"))
        result = run(["-c", code], tmp_path)
        assert (hide, result.returncode, result.stderr) == (hide, 0, b""), result.stderr[-300:]


@posix
@session_python
def test_record_inside_a_closed_folder_exits_2_with_one_line(tmp_path):
    (tmp_path / "shut").mkdir()
    record = record_copy(tmp_path / "shut")
    assert_passes(tmp_path, record)
    (tmp_path / "shut").chmod(0)
    try:
        assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), str(record).encode())
    finally:
        (tmp_path / "shut").chmod(0o700)
    assert_passes(tmp_path, record)


@posix
@session_python
def test_record_name_that_is_too_long_exits_2_with_one_line(tmp_path):
    assert_passes(tmp_path, record_copy(tmp_path))
    assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", "x" * 300), b"x" * 300)


def closed(*numbers):
    def close():
        for number in numbers:
            os.close(number)
    return close


def assert_native_passes(tmp_path):
    good, _ = native_texts()
    first = run(["-m", "telos_receipt.native"], tmp_path, input=good)
    assert (first.returncode, first.stderr) == (0, b"") and json.loads(first.stdout)["status"] == "PASS"


def assert_native_usage(result):
    from telos_receipt.native import USAGE
    assert (result.returncode, result.stdout, result.stderr) == (2, b"", USAGE.encode()), result.stderr[-300:]


@posix
def test_native_with_standard_input_closed_prints_usage(tmp_path):
    assert_native_passes(tmp_path)
    assert_native_usage(run(["-m", "telos_receipt.native"], tmp_path, preexec_fn=closed(0)))


@posix
def test_native_with_standard_input_that_cannot_be_read_prints_usage(tmp_path):
    assert_native_passes(tmp_path)
    with open(tmp_path / "write-only", "wb") as f:
        assert_native_usage(run(["-m", "telos_receipt.native"], tmp_path, stdin=f))


@posix
def test_native_with_nothing_to_read_yet_prints_usage(tmp_path):
    assert_native_passes(tmp_path)
    reader, writer = os.pipe()
    os.set_blocking(reader, False)
    try:
        assert_native_usage(run(["-m", "telos_receipt.native"], tmp_path, stdin=reader))
    finally:
        os.close(reader)
        os.close(writer)


def strict_json(raw):
    def refuse(word):
        raise ValueError("not strict JSON: " + word)
    assert raw.endswith(b"\n") and raw.count(b"\n") == 1, raw[-200:]
    return json.loads(raw, parse_constant=refuse)


def receipt_with_hash(tmp_path, stated, payload=b'{"v":1}'):
    (tmp_path / "stated.json").write_bytes(
        b'{"receipt_version":"telos/0.1-unsigned",' + (b'"payload":' + payload + b"," if payload else b"") + b'"integrity_hash":' + stated + b"}")
    return verify_receipt(tmp_path, "stated.json")


@pytest.mark.parametrize("payload", [b'{"v":1}', b""])
@pytest.mark.parametrize("stated", [b"1e400", b"-1e400", b"NaN", b"[NaN]", b'{"a":1e400}'])
def test_stated_hash_that_json_cannot_carry_still_gives_strict_json(tmp_path, stated, payload):
    from telos_receipt import verify_receipt as direct
    text = {"receipt_version": "telos/0.1-unsigned", "payload": {"v": 1}, "integrity_hash": "sha256:XYZ"}
    twin = receipt_with_hash(tmp_path, b'"sha256:XYZ"')
    assert (twin.returncode, twin.stderr) == (1, b"")
    assert twin.stdout == shown(json.dumps(direct(text), sort_keys=True, separators=(",", ":")) + "\n")
    result = receipt_with_hash(tmp_path, stated, payload)
    assert (result.returncode, result.stderr) == (1, b"")
    line = strict_json(result.stdout)
    assert set(line) == set(json.loads(twin.stdout)) and line["match"] is False
    assert line["stated_integrity_hash"] == "a value this line cannot show"
    assert line["reason"] == direct(json.loads((tmp_path / "stated.json").read_bytes()))["reason"]


@pytest.mark.parametrize("depth", [10, 80000, 105000, 130000])
def test_deeply_nested_stated_hash_gives_one_strict_line(tmp_path, depth):
    assert_good_receipt_exits_0(tmp_path)
    result = receipt_with_hash(tmp_path, b"[" * depth + b"]" * depth)
    assert (result.returncode, result.stderr) == (1, b""), result.stderr[-300:]
    assert strict_json(result.stdout)["match"] is False


@pytest.mark.parametrize("word", [b"1e400", b"-1e400", b"NaN"])
def test_numbers_json_cannot_carry_elsewhere_still_give_strict_json(tmp_path, word):
    assert_good_receipt_exits_0(tmp_path)
    inside = receipt_with_hash(tmp_path, b'"sha256:' + b"0" * 64 + b'"', b'{"v":' + word + b"}")
    assert (inside.returncode, inside.stderr) == (1, b"") and strict_json(inside.stdout)["match"] is False
    assert_native_passes(tmp_path)
    good, _ = native_texts()
    for key in json.loads(good):
        request = json.dumps({**json.loads(good), key: "@"}).encode().replace(b'"@"', word)
        result = run(["-m", "telos_receipt.native"], tmp_path, input=request)
        assert (result.returncode, result.stderr) == (2, b"") and strict_json(result.stdout)["status"] == "UNAVAILABLE"


def answering(tmp_path):
    write_good_receipt(tmp_path)
    good, _ = native_texts()
    (tmp_path / "request.json").write_bytes(good)
    record = record_copy(tmp_path)
    return [["telos_receipt", "verify-receipt", "good.json"], ["telos_receipt.native"], ["telos_receipt.native", "--help"],
            ["telos_receipt", "verify-session", str(SAMPLE), "--record", str(record)]]


@posix
@pytest.mark.parametrize("how", ["closed", "read-only", "no reader"])
@session_python
def test_answer_that_cannot_be_written_exits_2_with_one_line(tmp_path, how):
    for args in answering(tmp_path):
        with open(tmp_path / "request.json", "rb") as request:
            assert run(["-m", *args], tmp_path, stdin=request).returncode == 0
        reader, writer = os.pipe()
        os.close(reader)
        out = {"closed": None, "read-only": os.open(tmp_path / "good.json", os.O_RDONLY), "no reader": writer}
        try:
            with open(tmp_path / "request.json", "rb") as request:
                result = subprocess.run([sys.executable, "-m", *args], cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(ROOT)},
                                        stdin=request, stdout=out[how], stderr=subprocess.PIPE, timeout=60,
                                        preexec_fn=closed(1) if how == "closed" else None)
        finally:
            os.close(writer)
            os.close(out["read-only"])
        assert (args, result.returncode, result.stderr) == (args, 2, b"cannot write the result\n"), result.stderr[-300:]


@posix
@session_python
def test_refusal_keeps_its_exit_code_when_standard_error_is_closed(tmp_path):
    assert_good_receipt_exits_0(tmp_path)
    record = record_copy(tmp_path)
    (record / RECORD[1]).unlink()
    for args in (["telos_receipt", "verify-receipt", "missing.json"], ["telos_receipt", "verify-session", "missing.txt"],
                 ["telos_receipt", "verify-session", str(SAMPLE), "--record", str(record)], ["telos_receipt.native"]):
        for before in (None, closed(2)):
            result = run(["-m", *args], tmp_path, input=b'{"x": 1, "x": 2}', preexec_fn=before)
            assert (args, result.returncode) == (args, 2), result.stderr[-300:]
            assert bool(result.stderr) == (before is None)


def test_native_prints_its_keys_in_order(tmp_path):
    good, rows = native_texts()
    for sent, status in ((good, "PASS"), (rows["list"], "UNAVAILABLE")):
        result = run(["-m", "telos_receipt.native"], tmp_path, input=sent)
        answer = json.loads(result.stdout)
        assert answer["status"] == status
        assert result.stdout == shown(json.dumps(answer, sort_keys=True, separators=(",", ":")) + "\n")


EXACT = [("stdout", test_empty_session_file_reaches_the_checker, ()),
         pytest.param("stdout", test_missing_record_file_is_named_beside_the_checker_lines, (RECORD[0],),
                      marks=session_python),
         ("stdout", test_receipt_of_another_version_exits_1_beside_the_good_one, ("number",)),
         ("stderr", test_two_repeated_keys_in_a_native_request_name_the_first, ()),
         ("stdout", test_stated_hash_that_json_cannot_carry_still_gives_strict_json, (b"NaN", b'{"v":1}')),
         ("stdout", test_native_prints_its_keys_in_order, ())]


def printing(newline, stream="stdout", extra="", start=run):
    code = ("import runpy, sys\nsys.argv = sys.argv[1:]\nfor s in (sys.stdout, sys.stderr):\n"
            "    s.reconfigure(newline=%r)\ntry:\n    runpy.run_module(sys.argv[0], run_name='__main__')\n"
            "finally:\n    sys.%s.write(%r)\n" % (newline, stream, extra))
    return lambda args, cwd, **kw: start(["-c", code, *args[1:]], cwd, **kw)


@pytest.mark.parametrize("stream,row,args", EXACT, ids=lambda v: getattr(v, "__name__", None))
def test_exact_output_rows_hold_for_the_line_ending_of_the_system(tmp_path, monkeypatch, stream, row, args):
    here = sys.modules[__name__]
    for system, other in (("\r\n", "\n"), ("\n", "\r\n")):
        for newline, extra in ((system, ""), (other, ""), (system, "\n")):
            folder = tmp_path / str(len(list(tmp_path.iterdir())))
            folder.mkdir()
            with monkeypatch.context() as m:
                m.setattr(os, "linesep", system)
                m.setattr(here, "run", printing(newline, stream, extra))
                if (newline, extra) == (system, ""):
                    row(folder, *args)
                else:
                    with pytest.raises(AssertionError):
                        row(folder, *args)


@pytest.mark.skipif("os.name == 'nt'", reason="Windows itself shows that the files load")
def test_every_test_file_loads_on_a_system_that_is_not_posix(tmp_path):
    code = ("import importlib, os, sys\nfrom pathlib import Path\nimport pytest\n"
            "for name in ('pty', 'tty', 'termios', 'fcntl', 'resource', 'pwd', 'grp'):\n    sys.modules[name] = None\n"
            "for name in ('mkfifo', 'O_NONBLOCK', 'openpty', 'fork', 'getuid'):\n    vars(os).pop(name, None)\n"
            "os.name = 'other'\nsys.path.insert(0, %r)\n"
            "names = sorted(p.stem for p in Path(%r).glob('test_*.py'))\n"
            "for name in names:\n    importlib.import_module(name)\n"
            "import test_command_line, test_no_traceback\n"
            "assert test_command_line.posix.args[0] is True\n"
            "assert test_no_traceback.posix(lambda: 0).__unittest_skip__ is True\n"
            "print(len(names))\n" % (str(ROOT / "tests"), str(ROOT / "tests")))
    result = run(["-c", code], tmp_path)
    assert (result.returncode, result.stderr) == (0, b""), result.stderr[-600:]
    assert int(result.stdout) == len(list((ROOT / "tests").glob("test_*.py"))) > 10


@pytest.mark.parametrize("name,skipped", [("nt", True), ("posix", False)])
def test_the_row_for_other_systems_is_skipped_on_windows_only(monkeypatch, name, skipped):
    mark, = [m for m in getattr(test_every_test_file_loads_on_a_system_that_is_not_posix, "pytestmark", [])
             if m.name == "skipif"]
    with monkeypatch.context() as m:
        m.setattr(os, "name", name)
        taken = eval(mark.args[0], {"os": os})
    assert taken is skipped
