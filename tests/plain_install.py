import json
import os
import re
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOUND = ("import json\nfrom importlib.metadata import distributions, requires\nfrom importlib.util import find_spec\n"
         "names = {found.metadata['Name'].lower() for found in distributions()} - {'pip', 'setuptools'}\n"
         "print(json.dumps([sorted(names), requires('telos-receipt') or [], find_spec('cryptography') is not None]))\n")
ONE_EXTRA = re.compile(r"""[^;]+; *extra *== *['"][^'"]+['"]""")


def output(*command, cwd):
    return subprocess.run([str(part) for part in command], cwd=cwd, stdout=subprocess.PIPE, text=True, timeout=300, check=True).stdout.strip()


if __name__ == "__main__":
    promised, = re.findall(r"^python3 -c '(.+)'$", (ROOT / "README.md").read_text(encoding="utf-8"), re.MULTILINE)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        venv.create(Path(folder) / "plain", symlinks=os.name != "nt", with_pip=True)
        python = Path(folder) / "plain" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        output(python, "-I", "-m", "pip", "install", ROOT, cwd=folder)
        packages, declared, cryptography = json.loads(output(python, "-I", "-c", FOUND, cwd=folder))
        answer = output(python, "-I", "-c", promised, cwd=folder)
    needs = [need for need in declared if not ONE_EXTRA.fullmatch(need)]
    print("installed without extras: %s; needed by it: %s; cryptography present: %s; README command: %s"
          % (packages, needs, cryptography, answer))
    sys.exit(packages != ["telos-receipt"] or needs != [] or cryptography or answer != "match=True signature_verified=False")
