"""Shared paths and helpers for the tests."""
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

RULES = ROOT / "rules"
EXAMPLES = ROOT / "examples"


def copy_rules(test):
    """Give a test its own copy of rules/ that it can break safely."""
    folder = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, folder)
    target = folder / "rules"
    shutil.copytree(RULES, target)
    return target


def edit(rules_dir, file_name, old, new):
    """Replace text in one rule file. Fails if the text is not there exactly once."""
    path = next(rules_dir.rglob(file_name))
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise AssertionError(f"{file_name}: expected exactly one {old!r}, found {text.count(old)}")
    path.write_text(text.replace(old, new), encoding="utf-8")
