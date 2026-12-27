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
    "installed without extras first": "      - run: python tests/plain_install.py\n      - run: python -m pip install",
    "extras": "      - run: python -m pip install '.[native,dev]'\n",
    "suite": "      - run: python -m pytest -rs --junitxml=results.xml\n",
    "enough tests ran": "      - run: python tests/ran_enough.py results.xml\n",
    "checkout keeps line endings": "    steps:\n      - run: git config --global core.autocrlf false\n      - uses: actions/checkout@",
    "no credentials kept": "        with:\n          persist-credentials: false\n",
    "independent checker at one commit": "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n"
        "          repository: TELOS-Labs-AI/telos-verify\n          ref: 1e54eb78aae47a05f52dd2053f6538897d40c68c\n"
        "          path: telos-verify\n          persist-credentials: false\n      - uses: actions/setup-python@",
    "source removed between install and tests": "[native,dev]'\n      - run: rm -r telos_receipt\n      - run: python -m pytest",
    "tests find the independent checker": "--junitxml=results.xml\n        env:\n          TELOS_VERIFY: ${{ github.workspace }}/telos-verify\n",
    "one shell": "    defaults:\n      run:\n        shell: bash\n",
}


def problems(text):
    found = [name for name, line in NEEDED.items() if text.count(line) != 1]
    uses = re.findall(r"uses:(.*)", text)
    if len(uses) != 3 or not all(re.fullmatch(r" actions/[a-z-]+@[0-9a-f]{40}", use) for use in uses):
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
    ("triggers", "  pull_request:\n", ""), ("extras", "[native,dev]", "[dev]"),
    ("installed without extras first", "      - run: python tests/plain_install.py\n", ""),
    ("installed without extras first", "      - run: python tests/plain_install.py\n      - run: python -m pip install '.[native,dev]'\n",
     "      - run: python -m pip install '.[native,dev]'\n      - run: python tests/plain_install.py\n"),
    ("installed without extras first", "tests/plain_install.py", "tests/plain_install.py || true"),
    ("suite", "pytest -rs", "pytest"),
    ("enough tests ran", "      - run: python tests/ran_enough.py results.xml\n", ""),
    ("checkout keeps line endings", "      - run: git config --global core.autocrlf false\n", ""),
    ("checkout keeps line endings", "core.autocrlf false", "core.autocrlf true"),
    ("no credentials kept", "        with:\n          persist-credentials: false\n", ""),
    ("one shell", "    defaults:\n      run:\n        shell: bash\n", ""),
    ("full-sha pins", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist",
     "actions/checkout@v7\n        with:\n          persist"),
    ("full-sha pins", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          repository",
     "actions/checkout@v7\n        with:\n          repository"),
    ("independent checker at one commit", "          repository: TELOS-Labs-AI/telos-verify\n", ""),
    ("independent checker at one commit", "ref: 1e54eb78aae47a05f52dd2053f6538897d40c68c", "ref: main"),
    ("independent checker at one commit", "ref: 1e54eb78aae47a05f52dd2053f6538897d40c68c", "ref: 1e54eb7"),
    ("independent checker at one commit", "          path: telos-verify\n", ""),
    ("independent checker at one commit", "telos-verify\n          persist-credentials: false\n", "telos-verify\n"),
    ("source removed between install and tests", "      - run: rm -r telos_receipt\n", ""),
    ("source removed between install and tests", "      - run: rm -r telos_receipt\n      - run: python -m pytest -rs --junitxml=results.xml\n",
     "      - run: python -m pytest -rs --junitxml=results.xml\n      - run: rm -r telos_receipt\n"),
    ("tests find the independent checker", "        env:\n          TELOS_VERIFY: ${{ github.workspace }}/telos-verify\n", ""),
    ("tests find the independent checker", "TELOS_VERIFY:", "TELOS_VERIFIER:"),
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


ROWS = {"test_cross_verifier": 110, "test_installed_copy": 3, "test_line_endings": 2, "test_workflow": 85}


def rows(module, count, inside="", start=0):
    return "".join('<testcase classname="tests.%s" name="row%d">%s</testcase>' % (module, start + n, inside) for n in range(count))


def every(besides=""):
    return "".join(rows(module, count) for module, count in ROWS.items() if module != besides)


def ran_enough(tmp_path, version, cases):
    (tmp_path / "results.xml").write_text("<testsuites><testsuite>%s</testsuite></testsuites>" % cases)
    child = ("import runpy, sys\nsys.version_info = %r\nsys.argv = ['ran_enough.py', 'results.xml']\n"
             "runpy.run_path(%r, run_name='__main__')\n" % ((*version, 0, "final", 0), str(ROOT / "tests" / "ran_enough.py")))
    result = subprocess.run([sys.executable, "-c", child], cwd=tmp_path, capture_output=True, timeout=60, check=False)
    assert result.stderr == b""
    return result.returncode, result.stdout.decode().splitlines()


@pytest.mark.parametrize("version,least", [((3, 10), 510), ((3, 11), 680), ((3, 14), 680)])
@pytest.mark.parametrize("last,code", [("", 0), (None, 1), ("<skipped/>", 1), ("<failure/>", 1), ("<error/>", 1)])
def test_a_run_that_skips_its_tests_is_not_enough(tmp_path, version, least, last, code):
    count = least - 1 - sum(ROWS.values())
    cases = every() + rows("test_other", count) + ("" if last is None else rows("test_other", 1, last, count))
    returned, printed = ran_enough(tmp_path, version, cases)
    assert (returned, printed[0]) == (code, "%d tests passed, at least %d needed" % (least - code, least))


@pytest.mark.parametrize("module", ROWS)
@pytest.mark.parametrize("last,code", [("", 0), (None, 1), ("<skipped/>", 1), ("<failure/>", 1)])
def test_a_run_that_skips_a_needed_file_is_not_enough(tmp_path, module, last, code):
    count = ROWS[module] - 1
    cases = every(module) + rows("test_other", 1000) + rows(module, count) + ("" if last is None else rows(module, 1, last, count))
    returned, printed = ran_enough(tmp_path, (3, 14), cases)
    assert returned == code
    assert "%s: %d passed, at least %d needed" % (module, ROWS[module] - code, ROWS[module]) in printed


@pytest.mark.parametrize("module", [*ROWS, "test_other"])
@pytest.mark.parametrize("result", ["skipped", "failure", "error"])
def test_one_more_row_that_did_not_pass_in_a_needed_file_is_red(tmp_path, module, result):
    cases = every() + rows("test_other", 1000)
    assert ran_enough(tmp_path, (3, 14), cases)[0] == 0
    returned, printed = ran_enough(tmp_path, (3, 14), cases + rows(module, 1, "<%s/>" % result, 5000))
    assert returned == (module in ROWS)
    assert ("%s: 1 did not pass" % module in printed) is (module in ROWS)


@pytest.mark.parametrize("module", [*ROWS, "test_other"])
def test_a_row_that_stands_twice_is_red_and_counts_once(tmp_path, module):
    cases = every() + rows("test_other", 1000)
    returned, printed = ran_enough(tmp_path, (3, 14), cases)
    assert (returned, printed[-1]) == (0, "0 rows stand twice")
    again, twice = ran_enough(tmp_path, (3, 14), cases + rows(module, 1))
    assert (again, twice) == (1, [*printed[:-1], "1 rows stand twice"])
