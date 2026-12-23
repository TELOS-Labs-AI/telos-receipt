import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "tests.yml"
NEEDED = {
    "systems": "        os: [windows-latest, ubuntu-latest]\n",
    "versions": "        python: ['3.10', '3.11', '3.12', '3.13', '3.14']\n",
    "runs on the matrix system": "    runs-on: ${{ matrix.os }}\n",
    "uses the matrix version": "          python-version: ${{ matrix.python }}\n",
    "every job finishes": "      fail-fast: false\n",
    "time limit": "    timeout-minutes: 10\n",
    "read-only": "\npermissions:\n  contents: read\n\n",
    "triggers": "\non:\n  push:\n  pull_request:\n\n",
    "extras": "      - run: python -m pip install '.[native,dev]'\n",
    "suite": "      - run: python -m pytest -rs --junitxml=results.xml\n",
    "enough tests ran": "      - run: python tests/ran_enough.py results.xml 200\n",
}


def problems(text):
    found = [name for name, line in NEEDED.items() if text.count(line) != 1]
    uses = re.findall(r"uses:(.*)", text)
    if len(uses) != 2 or not all(re.fullmatch(r" actions/[a-z-]+@[0-9a-f]{40}", use) for use in uses):
        found.append("full-sha pins")
    if text.count("permissions:") != 1 or "write" in text:
        found.append("no other permission")
    if re.search(r"secrets|upload|publish|continue-on-error|\bif:|\|\|", text):
        found.append("nothing sent and nothing excused")
    if "#" in text:
        found.append("no comments")
    return found


FAULTS = [
    ("systems", "windows-latest, ", ""), ("versions", "'3.10', ", ""), ("versions", ", '3.14'", ""),
    ("runs on the matrix system", "${{ matrix.os }}", "ubuntu-latest"),
    ("uses the matrix version", "${{ matrix.python }}", "'3.12'"), ("every job finishes", "fail-fast: false", "fail-fast: true"),
    ("time limit", "timeout-minutes: 10", "timeout-minutes: 100"), ("read-only", "contents: read", "contents: write"),
    ("no other permission", "    timeout-minutes", "    permissions:\n      contents: read\n    timeout-minutes"),
    ("triggers", "  pull_request:\n", ""), ("extras", "[native,dev]", "[dev]"), ("suite", "pytest -rs", "pytest"),
    ("enough tests ran", "results.xml 200", "results.xml 0"),
    ("full-sha pins", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7"),
    ("full-sha pins", "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "6d4fd22"),
    ("nothing sent and nothing excused", "      - run: python -m pytest", "      - continue-on-error: true\n        run: python -m pytest"),
    ("no comments", "name: tests\n", "name: tests # all\n"),
]


@pytest.mark.skipif(not (ROOT / ".github").exists(), reason="the source archive does not carry the workflow")
@pytest.mark.parametrize("name,old,new", FAULTS)
def test_workflow_holds_and_one_fault_is_named(name, old, new):
    text = WORKFLOW.read_text(encoding="utf-8")
    assert problems(text) == []
    assert text.count(old) == 1
    assert name in problems(text.replace(old, new))


@pytest.mark.parametrize("cases,least,code", [("<testcase/><testcase/>", 2, 0), ("<testcase/>", 2, 1), ("", 1, 1),
                                              ("<testcase/><testcase><skipped/></testcase>", 2, 1),
                                              ("<testcase/><testcase><failure/></testcase>", 2, 1),
                                              ("<testcase/><testcase><error/></testcase>", 2, 1)])
def test_a_run_that_skips_its_tests_is_not_enough(tmp_path, cases, least, code):
    (tmp_path / "results.xml").write_text("<testsuites><testsuite>%s</testsuite></testsuites>" % cases)
    result = subprocess.run([sys.executable, str(ROOT / "tests" / "ran_enough.py"), "results.xml", str(least)],
                            cwd=tmp_path, capture_output=True, timeout=60, check=False)
    assert (result.returncode, result.stderr) == (code, b"")
