"""Check that rules are well formed and documented. This says nothing about matching."""
import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.plugins import InstalledSigmaPlugins
from sigma.validation import SigmaValidator

from .evaluate import load_cases
from .rules import detections, load_rules

REQUIRED = ["title", "id", "name", "status", "description", "author", "date", "level"]

# These two download the current ATT&CK and D3FEND lists, which would make the result
# depend on the network. REPORT.md records a separate online check.
ONLINE_VALIDATORS = {"attacktag", "d3_fendtag"}


def _check_file(path):
    try:
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        SigmaCollection.load_ruleset([str(path)], resolve_references=False)
    except (yaml.YAMLError, SigmaError) as error:
        return [f"{path.name}: {error}"]
    return [f"{path.name}: missing {key}" for doc in documents for key in REQUIRED if not doc.get(key)]


def _check_detection(name, rule, tested):
    """Checks for rules that raise alerts. Building blocks are exempt."""
    problems = []
    if not rule.falsepositives:
        problems.append(f"{name}: missing falsepositives")
    if not any(tag.namespace == "attack" and tag.name.startswith("t1") for tag in rule.tags):
        problems.append(f"{name}: no ATT&CK technique in tags")
    if name not in tested:
        problems.append(f"{name}: no example events")
    return problems


def validate(rules_dir, examples_dir):
    """Return a list of problems. An empty list means the rules are valid."""
    problems = [p for path in sorted(rules_dir.rglob("*.yml")) for p in _check_file(path)]
    try:
        collection = load_rules(rules_dir)
    except (yaml.YAMLError, SigmaError) as error:
        return problems or [str(error)]
    try:
        # Conditions are only resolved on conversion, so this finds names that do not exist.
        sqliteBackend(fulltext_field="message").convert(collection)
    except SigmaError as error:
        problems.append(str(error))

    available = InstalledSigmaPlugins.autodiscover().validators
    offline = [cls for name, cls in available.items() if name not in ONLINE_VALIDATORS]
    problems += [str(issue) for issue in SigmaValidator(offline).validate_rules(collection.rules)]

    tested = load_cases(examples_dir)
    for name, rule in detections(collection).items():
        problems += _check_detection(name, rule, tested)
    return problems
