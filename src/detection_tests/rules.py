"""Load the rule files. Every other module gets its rules from here."""
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule


def load_rules(rules_dir):
    """Load all rules together, because correlation rules refer to other files."""
    return SigmaCollection.load_ruleset([str(rules_dir)])


def detections(collection):
    """Return {name: rule} for the rules that raise alerts.

    A rule that a correlation refers to is only a building block, so it is left out.
    """
    used = {
        reference.rule.name
        for rule in collection.rules
        if isinstance(rule, SigmaCorrelationRule)
        for reference in rule.rules
    }
    return {rule.name: rule for rule in collection.rules if rule.name not in used}


def log_source(rule):
    """Name the kind of event a rule reads, following correlations to their base rules."""
    while isinstance(rule, SigmaCorrelationRule):
        rule = rule.rules[0].rule
    return rule.logsource.category or rule.logsource.service
