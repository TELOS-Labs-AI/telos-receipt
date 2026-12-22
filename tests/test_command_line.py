import json
import os
import pty
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def run(args, cwd, **kw):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    return subprocess.run([sys.executable, *args], cwd=cwd, env=env, capture_output=True, timeout=60, **kw)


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


def test_native_on_a_terminal_prints_usage(tmp_path):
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
    assert result.stdout == "".join(line + "\n" for line in expected["lines"]).encode()


def record_files(record):
    return {name: (record / name).read_bytes() for name in RECORD if (record / name).is_file()}


def assert_passes(tmp_path, record):
    good = verify_session(tmp_path, str(SAMPLE), "--record", str(record))
    assert (good.returncode, first_line(good.stdout), good.stderr) == (0, FIRST, b"")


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
def test_record_file_at_or_over_file_limit_gives_the_checker_answer(tmp_path, name, size):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    raw = (record / name).read_bytes()
    (record / name).write_bytes(raw.ljust(size, b" "))
    assert_checked(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), SAMPLE.read_bytes(), record_files(record))


@pytest.mark.parametrize("name", RECORD)
def test_unreadable_record_file_exits_2_with_one_line(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).chmod(0)
    try:
        assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), name.encode(), b"cannot read")
    finally:
        (record / name).chmod(0o644)


@pytest.mark.parametrize("command", ["verify-session", "verify-receipt"])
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
def test_record_name_that_is_a_folder_exits_2(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).unlink()
    (record / name).mkdir()
    assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", str(record)), name.encode(), b"not a file")


def test_record_that_is_not_a_folder_exits_2(tmp_path):
    assert_passes(tmp_path, record_copy(tmp_path))
    (tmp_path / "plain").write_bytes(b"x")
    for where in ("plain", "nowhere"):
        assert_refused(verify_session(tmp_path, str(SAMPLE), "--record", where), where.encode(), b"not a folder")


@pytest.mark.parametrize("name", RECORD)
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
def test_missing_record_file_is_named_beside_the_checker_lines(tmp_path, name):
    from telos_receipt.session import verify_session as direct
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).unlink()
    result = verify_session(tmp_path, str(SAMPLE), "--record", str(record))
    expected = direct(SAMPLE.read_bytes(), record_files(record))
    assert result.returncode == expected["exit_code"]
    assert result.stdout == "".join(line + "\n" for line in expected["lines"]).encode()
    if expected["reason"] == "IO":
        assert result.stderr.splitlines() == [b"not found: " + str(record / name).encode()]
    else:
        assert result.stderr == b""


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
def test_named_pipe_with_no_writer_as_the_file_exits_2_without_waiting(tmp_path, command):
    shutil.copyfile(SAMPLE, tmp_path / "good.txt")
    good = bounded(["-m", "telos_receipt", command, "good.txt"], tmp_path)
    assert good.returncode in (1, 2) and good.stdout
    os.mkfifo(tmp_path / "pipe")
    assert_refused(bounded(["-m", "telos_receipt", command, "pipe"], tmp_path), b"pipe", b"not a file")


@pytest.mark.parametrize("name", RECORD)
def test_named_pipe_with_no_writer_as_a_record_file_exits_2_without_waiting(tmp_path, name):
    record = record_copy(tmp_path)
    assert_passes(tmp_path, record)
    (record / name).unlink()
    os.mkfifo(record / name)
    assert_refused(bounded(["-m", "telos_receipt", "verify-session", str(SAMPLE), "--record", str(record)], tmp_path),
                   name.encode(), b"not a file")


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
    tail = b',"expected_sha256":' + b"[" * depth + b"]" * depth + b"}"
    for raw in (json.dumps(request)[:-1].encode() + tail, b"[" * depth):
        result = run(["-m", "telos_receipt.native"], tmp_path, input=raw)
        assert b"Traceback" not in result.stderr and result.stderr == b"", result.stderr[-300:]
        assert result.returncode == 2 and json.loads(result.stdout)["status"] == "UNAVAILABLE"
