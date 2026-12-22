import json
import os
import pty
import subprocess
import sys
from pathlib import Path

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
