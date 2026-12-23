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
    "enough tests ran": "      - run: python tests/ran_enough.py results.xml\n",
    "checkout keeps line endings": "    steps:\n      - run: git config --global core.autocrlf false\n      - uses: actions/checkout@",
    "no credentials kept": "        with:\n          persist-credentials: false\n",
    "one shell": "    defaults:\n      run:\n        shell: bash\n",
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
    ("enough tests ran", "      - run: python tests/ran_enough.py results.xml\n", ""),
    ("checkout keeps line endings", "      - run: git config --global core.autocrlf false\n", ""),
    ("checkout keeps line endings", "core.autocrlf false", "core.autocrlf true"),
    ("no credentials kept", "        with:\n          persist-credentials: false\n", ""),
    ("one shell", "    defaults:\n      run:\n        shell: bash\n", ""),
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


PASS = "<testcase/>"


@pytest.mark.parametrize("version,least", [((3, 10), 300), ((3, 11), 500), ((3, 14), 500)])
@pytest.mark.parametrize("extra,code", [(PASS, 0), ("", 1), ("<testcase><skipped/></testcase>", 1),
                                        ("<testcase><failure/></testcase>", 1), ("<testcase><error/></testcase>", 1)])
def test_a_run_that_skips_its_tests_is_not_enough(tmp_path, version, least, extra, code):
    cases = PASS * (least - 1) + extra
    (tmp_path / "results.xml").write_text("<testsuites><testsuite>%s</testsuite></testsuites>" % cases)
    child = ("import runpy, sys\nsys.version_info = %r\nsys.argv = ['ran_enough.py', 'results.xml']\n"
             "runpy.run_path(%r, run_name='__main__')\n" % ((*version, 0, "final", 0), str(ROOT / "tests" / "ran_enough.py")))
    result = subprocess.run([sys.executable, "-c", child], cwd=tmp_path, capture_output=True, timeout=60, check=False)
    assert (result.returncode, result.stderr) == (code, b"")
    assert result.stdout.decode().strip() == "%d tests passed, at least %d needed" % (least - 1 + (extra == PASS), least)
