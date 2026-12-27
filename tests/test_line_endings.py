import hashlib
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PINNED = {"telos_receipt/_session_vendor/slh_dsa.py", "telos_receipt/_session_vendor/verify_bundle.py",
          "telos_receipt/_session_vendor/verify_session_record.py", "telos_receipt/_native_vendor/hermes_v2.py",
          "telos_receipt/_native_vendor/verify_native_v2.py"}
pytestmark = pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs a Git checkout")


def changed(tmp_path, attributes):
    (tmp_path / "template" / "info").mkdir(parents=True)
    (tmp_path / "template" / "info" / "attributes").write_text(attributes)
    copy = tmp_path / "copy"
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    subprocess.run(["git", "-c", "core.autocrlf=true", "clone", "--quiet", "--template", str(tmp_path / "template"), str(ROOT), str(copy)],
                   env=env, capture_output=True, timeout=60, check=True)
    listed = subprocess.run(["git", "-C", str(copy), "ls-tree", "-r", "-z", "HEAD"], env=env, capture_output=True, timeout=60, check=True)
    committed = {name: entry.split()[2] for entry, name in (line.split("\t") for line in listed.stdout.decode().split("\0") if line)}
    assert PINNED <= set(committed)
    files = {name: (copy / name).read_bytes() for name in committed}
    return {name for name, raw in files.items() if hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest() != committed[name]}


def test_a_checkout_that_converts_line_endings_keeps_the_committed_bytes(tmp_path):
    assert changed(tmp_path, "") == set()


def test_without_the_attributes_the_same_checkout_changes_every_pinned_file(tmp_path):
    assert PINNED <= changed(tmp_path, "* !text !eol\n")
