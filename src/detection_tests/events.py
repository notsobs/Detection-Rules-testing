"""Turn example events into rows with a fixed set of fields.

The field lists are explicit so that a misspelled field in a rule or an example is an
error. Without them it would look like a rule that simply did not match.
"""
import re
from datetime import datetime
from pathlib import Path

PROPS = Path(__file__).resolve().parents[2] / "configs" / "props.conf"

FIELDS = {
    "process_creation": ["timestamp", "Image", "OriginalFileName", "CommandLine", "ParentImage", "User"],
    "registry_set": ["timestamp", "Image", "TargetObject", "Details", "User"],
    "sshd": ["timestamp", "message", "user", "src_ip"],
}


class EventError(ValueError):
    """An example event cannot be used."""


def _login_regex():
    for line in PROPS.read_text(encoding="utf-8").splitlines():
        if line.startswith("EXTRACT-sshd_login"):
            pattern = line.split("=", 1)[1].strip()
            return re.compile(pattern.replace("(?<", "(?P<"))
    raise EventError(f"EXTRACT-sshd_login not found in {PROPS}")


LOGIN = _login_regex()


def _check_time(value):
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise EventError(f"not an ISO 8601 timestamp: {value!r}") from None
    if parsed.tzinfo is None:
        raise EventError(f"timestamp has no UTC offset: {value!r}")
    return value


def parse_sshd(line):
    """Parse one Ubuntu auth.log line that starts with an ISO 8601 timestamp."""
    timestamp, _, message = line.partition(" ")
    match = LOGIN.search(message)
    return {
        "timestamp": _check_time(timestamp),
        "message": message,
        "user": match["user"] if match else None,
        "src_ip": match["src_ip"] if match else None,
    }


def prepare(source, events):
    """Return events as complete rows for the given log source."""
    if source == "sshd":
        return [parse_sshd(line) for line in events]
    rows = []
    for event in events:
        unknown = sorted(set(event) - set(FIELDS[source]))
        if unknown:
            raise EventError(f"unknown {source} field: {', '.join(unknown)}")
        _check_time(event.get("timestamp"))
        rows.append({field: event.get(field) for field in FIELDS[source]})
    return rows
