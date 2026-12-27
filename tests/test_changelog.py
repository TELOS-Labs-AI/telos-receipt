"""Keep the release notes with the source version that introduced each change."""
from pathlib import Path

from telos_receipt import __version__

ROOT = Path(__file__).resolve().parent.parent


def test_release_notes_and_distribution_version():
    assert __version__ == "0.1.6"
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    notes = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split("## Unreleased\n", 1)[1]
    unreleased, releases = notes.split("\n## 0.1.6\n", 1)
    assert not unreleased.strip()
    latest, releases = releases.split("\n## 0.1.5\n", 1)
    for change in ("0.1.3, 0.1.4 and 0.1.5 were not uploaded to PyPI", "or the result cannot be written"):
        assert change in latest and change not in releases
    latest, releases = releases.split("\n## 0.1.4\n", 1)
    for change in ("Help text for every command exits 2", "A usage error exits 2", "With unbuffered output"):
        assert change in latest and change not in releases
    newest, releases = releases.split("\n## 0.1.3\n", 1)
    for change in ("python -m telos_receipt", "--help", "verify-session"):
        assert change in newest and change not in unreleased and change not in releases
    current, older = releases.split("\n## 0.1.2\n", 1)
    previous = older.split("\n## ", 1)[0]
    for change in ("verify_session", "digest mismatch", "`lead_screen`", "`reason`", "`quote_miss`",
                   "second published change of purpose", "`ANSWER_LINK`", "`2026-02-30`"):
        assert change in current and change not in unreleased and change not in previous
    builders = "`build_receipt` and `build_action_receipt` refuse"
    assert builders in previous and builders not in current and builders not in unreleased
