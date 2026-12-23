import base64
import hashlib
import json
import os
import subprocess
import sys
from importlib.metadata import distribution
from pathlib import Path

import pytest

import telos_receipt

ROOT = Path(__file__).resolve().parent.parent
installed = pytest.mark.skipif((ROOT / "telos_receipt").exists(), reason="the source tree is here, so this run tests the source")


def loaded(first, cwd):
    result = subprocess.run([sys.executable, "-c", "import json, telos_receipt\nprint(json.dumps(telos_receipt.__file__))"], cwd=cwd,
                            env={**os.environ, "PYTHONPATH": str(first)}, capture_output=True, text=True, timeout=60, check=True)
    return Path(json.loads(result.stdout)).resolve()


@installed
def test_this_process_and_its_children_load_the_file_pip_installed(tmp_path):
    expected = Path(distribution("telos-receipt").locate_file("telos_receipt/__init__.py")).resolve()
    assert ROOT not in expected.parents
    assert (Path(telos_receipt.__file__).resolve(), loaded(ROOT, tmp_path)) == (expected, expected)


@installed
def test_every_installed_file_has_the_hash_pip_recorded():
    files = {path.as_posix(): path for path in distribution("telos-receipt").files if path.parts[0] == "telos_receipt" and path.hash}
    assert {"telos_receipt/__main__.py", "telos_receipt/_session_vendor/verify_session_record.py"} <= set(files)
    found = {name: base64.urlsafe_b64encode(hashlib.sha256(path.read_binary()).digest()).rstrip(b"=").decode()
             for name, path in files.items()}
    assert found == {name: path.hash.value for name, path in files.items()}


def test_a_source_tree_left_in_place_would_be_loaded_instead(tmp_path):
    (tmp_path / "telos_receipt").mkdir()
    source = tmp_path / "telos_receipt" / "__init__.py"
    source.write_text("")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert loaded(tmp_path, elsewhere) == source.resolve() != Path(telos_receipt.__file__).resolve()
