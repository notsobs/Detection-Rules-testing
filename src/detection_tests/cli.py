"""Command line: validate, test and convert."""
import argparse
from pathlib import Path

from .convert import HANDWRITTEN, check_queries, write_queries
from .evaluate import run_all
from .validate import validate

ROOT = Path(__file__).resolve().parents[2]
RULES, EXAMPLES, QUERIES = ROOT / "rules", ROOT / "examples", ROOT / "queries" / "splunk"

OUTCOMES = {
    ("malicious", True): "caught",
    ("malicious", False): "known miss",
    ("benign", True): "known false positive",
    ("benign", False): "quiet",
}


def _report(problems, success):
    for problem in problems:
        print(f"PROBLEM  {problem}")
    if not problems:
        print(success)
    return 1 if problems else 0


def _test():
    results = run_all(RULES, EXAMPLES)
    current = None
    for r in results:
        if r.rule != current:
            current = r.rule
            print(f"\n{current}")
        status = "ok  " if r.passed else "FAIL"
        wanted = "should match" if r.expected else "should not match"
        outcome = OUTCOMES[r.label, r.matched] if r.passed else wanted
        print(f"  {status}  {outcome:<21} {r.case}")
    failed = sum(not r.passed for r in results)
    print(f"\n{len(results)} cases, {failed} not as expected. Synthetic events, evaluated in SQLite, not in Splunk.")
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="detect.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate", help="check rule syntax and documentation")
    commands.add_parser("test", help="run every rule against its example events")
    convert = commands.add_parser("convert", help="write the Splunk queries")
    convert.add_argument("--check", action="store_true", help="only report queries that are out of date")
    args = parser.parse_args(argv)

    if args.command == "validate":
        return _report(validate(RULES, EXAMPLES), "All rules are valid.")
    if args.command == "test":
        return _test()
    if args.check:
        return _report(check_queries(RULES, QUERIES), "Splunk queries are up to date.")
    for name in write_queries(RULES, QUERIES):
        print(f"wrote  {name}.spl")
    for name in sorted(HANDWRITTEN):
        print(f"kept   {name}.spl (handwritten)")
    return 0
