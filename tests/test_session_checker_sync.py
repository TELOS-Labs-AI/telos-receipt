"""The bundled session checker is the published one plus a listed set of SDK changes.

session-checker-changes.json lists every line that differs from the checker the
TES page serves, with the digest of the published lines it replaces. Set
TES_LIVE_CHECKER to a folder holding the published files to compare them directly.
"""
import ast
import difflib
import hashlib
import json
import os
from pathlib import Path

import pytest

from telos_receipt import session

VENDOR = session._CHECKER.parent
FILES = json.loads((Path(__file__).parent / "fixtures" / "session-checker-changes.json").read_text(encoding="utf-8"))


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def lines(path):
    return path.read_bytes().splitlines(keepends=True)


def test_every_bundled_checker_file_is_listed():
    assert {path.name for path in VENDOR.glob("*.py")} == set(FILES)


@pytest.mark.parametrize("name", FILES)
def test_bundled_checker_differs_only_in_the_listed_lines(name):
    rest, listed = lines(VENDOR / name), FILES[name]
    for change in reversed(listed["changes"]):
        start, stop = change["line"] - 1, change["line"] - 1 + len(change["sdk"])
        assert [line.decode().rstrip("\n") for line in rest[start:stop]] == change["sdk"]
        del rest[start:stop]
    assert sha256(b"".join(rest)) == listed["common_sha256"]
    if not listed["changes"]:
        assert listed["common_sha256"] == listed["live_sha256"]


def without_comments(source):
    """Comments never reach the syntax tree; docstrings do, so drop those too."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and ast.get_docstring(node) is not None:
            node.body = node.body[1:] or [ast.Pass()]
    return ast.dump(tree)


@pytest.mark.skipif("TES_LIVE_CHECKER" not in os.environ, reason="set TES_LIVE_CHECKER to the published checker's folder")
@pytest.mark.parametrize("name", FILES)
def test_listed_changes_match_the_published_checker(name):
    published, listed = Path(os.environ["TES_LIVE_CHECKER"]) / name, FILES[name]
    assert sha256(published.read_bytes()) == listed["live_sha256"]
    ours, theirs = lines(VENDOR / name), lines(published)
    found = [{"line": a + 1, "sdk": [line.decode().rstrip("\n") for line in ours[a:b]], "live_line": c + 1,
              "live_lines": d - c, "live_sha256": sha256(b"".join(theirs[c:d]))}
             for kind, a, b, c, d in difflib.SequenceMatcher(None, ours, theirs, autojunk=False).get_opcodes()
             if kind != "equal"]
    assert found == [{k: v for k, v in change.items() if k != "why"} for change in listed["changes"]]
    if all(change["why"] == "comment" for change in listed["changes"]):
        assert without_comments((VENDOR / name).read_text("utf-8")) == without_comments(published.read_text("utf-8"))
