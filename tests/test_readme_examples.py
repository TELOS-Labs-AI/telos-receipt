"""Run the README's receipt and session examples as a reader would, in an empty folder."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

session_python = pytest.mark.skipif(sys.version_info < (3, 11), reason="session checks need Python 3.11")

ROOT = Path(__file__).resolve().parent.parent
SIGNED = Path(__file__).parent / "fixtures" / "signed-session"
FIFTH = "trust/slh-dsa/witness-enrollment.json"


def example(marker):
    blocks = re.findall(r"```python\n(.*?)```", (ROOT / "README.md").read_text(encoding="utf-8"), re.S)
    block, = [b for b in blocks if marker in b]
    return block


def run(code, cwd):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), os.environ.get("PYTHONPATH", "")])}
    return subprocess.run([sys.executable, "-c", code], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)


def cli(path):
    checkout = os.environ.get("TELOS_VERIFY")
    if not checkout:
        pytest.skip("set TELOS_VERIFY to a telos-verify checkout")
    return subprocess.run([sys.executable, str(Path(checkout) / "telos_verify.py"), str(path)],
                          capture_output=True, text=True, timeout=60)


@pytest.fixture
def saved(tmp_path):
    first = run(example("build_action_receipt("), tmp_path)
    assert (first.returncode, first.stdout) == (0, "match=True signature_verified=False\n"), first.stderr
    second = run(example("changed.json"), tmp_path)
    assert (second.returncode, second.stdout) == (0, "match=False\n"), second.stderr
    return tmp_path


def test_changed_copy_differs_from_the_saved_receipt_by_one_number(saved):
    receipt, changed = (json.loads((saved / name).read_text()) for name in ("receipt.json", "changed.json"))
    assert (receipt["payload"]["composite_score"], changed["payload"]["composite_score"]) == (0.81, 0.82)
    changed["payload"]["composite_score"] = 0.81
    assert changed == receipt


def test_the_readme_promises_what_every_telos_verify_version_says_of_an_unsigned_receipt(saved):
    line, = [x for x in (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
             if x.startswith("python3 telos-verify/telos_verify.py receipt.json")]
    assert line.split("#")[1] == " the recorded hash matches; there is no signature to check"
    said = cli(saved / "receipt.json").stdout
    assert "each recorded hash matches canonical JSON of its supplied payload" in said and "carry no signature" in said


def test_independent_verifier_accepts_the_saved_receipt_and_refuses_the_changed_copy(saved):
    assert cli(saved / "receipt.json").returncode == 0
    refused = cli(saved / "changed.json")
    assert refused.returncode == 1 and "TV-HASH-004" in refused.stdout
    assert cli(saved / "receipt.json").returncode == 0


@pytest.fixture
def bundle(tmp_path):
    shutil.copytree(SIGNED, tmp_path / "record-bundle")
    shutil.copy(SIGNED / "tes-signed-sample.txt", tmp_path / "tes-session-bundle.txt")
    return tmp_path


@session_python
def test_one_signature_example_needs_four_files(bundle):
    (bundle / "record-bundle" / FIFTH).unlink()
    result = run(example("# One-signature record"), bundle)
    assert result.returncode == 0 and "exit_code 0" in result.stdout, result.stderr


@session_python
def test_two_signature_example_reads_the_fifth_file(bundle):
    code = example("# Two-signature record")
    result = run(code, bundle)
    assert result.returncode == 0 and "exit_code 0" in result.stdout, result.stderr
    (bundle / "record-bundle" / FIFTH).unlink()
    missing = run(code, bundle)
    assert missing.returncode == 1 and "FileNotFoundError" in missing.stderr and "exit_code" not in missing.stdout


def test_session_section_gives_one_file_count_for_each_record_format():
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "five files for a two-signature record, four for an earlier one" in text
    assert "mapping five" not in text


def test_first_example_prints_match_and_signature(tmp_path):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    code, = re.findall(r"python3 -c '(from telos_receipt import build_receipt, verify_receipt;.*)'", text)
    result = run(code, tmp_path)
    assert (result.returncode, result.stdout) == (0, "match=True signature_verified=False\n"), result.stderr
    assert "It prints `match=True signature_verified=False`." in text


def test_readme_says_what_exit_1_means_and_warns_about_repeated_keys():
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "exit 1: does not match, or is not a receipt" in text
    assert "plain `json.load` keeps the last of two equal keys, so use the command for files from others" in text
