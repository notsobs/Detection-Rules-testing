"""Run rules against example events in an in-memory SQLite database.

pySigma turns each rule into SQL, so what is tested is the rule itself and not a second
copy of its logic written in Python.
"""
import sqlite3
from dataclasses import dataclass

import yaml
from sigma.backends.sqlite import sqliteBackend

from .events import FIELDS, prepare
from .rules import detections, load_rules, log_source


class EvaluationError(RuntimeError):
    """The rule could not be run, which is different from not matching."""


@dataclass
class Result:
    rule: str
    case: str
    label: str
    expected: bool
    matched: bool
    why: str

    @property
    def passed(self):
        return self.matched == self.expected


def load_cases(examples_dir):
    """Return {rule name: [case, ...]} from the example files."""
    cases = {}
    for path in sorted(examples_dir.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        cases[data["rule"]] = data["cases"]
    return cases


def _queries(collection):
    """Convert everything once and return {rule name: SQL}."""
    backend = sqliteBackend(collate_nocase=True, fulltext_field="message")
    backend.convert(collection)
    return {
        name: rule.get_conversion_result()[0]
        for name, rule in detections(collection).items()
    }


def _matches(query, source, events):
    fields = FIELDS[source]
    names = ", ".join(f'"{f}"' for f in fields)
    db = sqlite3.connect(":memory:")
    try:
        db.execute(f"CREATE TABLE logs ({names})")
        db.executemany(
            f"INSERT INTO logs VALUES ({', '.join('?' * len(fields))})",
            [[row[f] for f in fields] for row in prepare(source, events)],
        )
        return bool(db.execute(query).fetchall())
    except sqlite3.Error as error:
        raise EvaluationError(str(error)) from error
    finally:
        db.close()


def run_rule(rules_dir, name, events):
    """Return True if the named rule matches these events."""
    collection = load_rules(rules_dir)
    source = log_source(detections(collection)[name])
    return _matches(_queries(collection)[name], source, events)


def run_all(rules_dir, examples_dir, only=None):
    """Run every example case, or only those of one rule."""
    collection = load_rules(rules_dir)
    rules, queries = detections(collection), _queries(collection)
    return [
        Result(
            rule=name,
            case=case["name"],
            label=case["label"],
            expected=case["expect"] == "match",
            matched=_matches(queries[name], log_source(rules[name]), case["events"]),
            why=case["why"],
        )
        for name, cases in load_cases(examples_dir).items()
        if only in (None, name)
        for case in cases
    ]
