"""Convert the rules to Splunk searches and keep the committed copies up to date."""
from pathlib import Path

from sigma.backends.splunk import SplunkBackend
from sigma.processing.pipeline import ProcessingPipeline

from .rules import detections, load_rules

PIPELINE = Path(__file__).resolve().parents[2] / "configs" / "splunk-pipeline.yml"

# The converter puts a non-streaming command inside multisearch for this rule, which
# Splunk does not accept. The query is written by hand; see REPORT.md.
HANDWRITTEN = {"ssh_burst_then_success"}


def build_queries(rules_dir):
    """Return {rule name: SPL} for every rule the converter can handle."""
    collection = load_rules(rules_dir)
    pipeline = ProcessingPipeline.from_yaml(PIPELINE.read_text(encoding="utf-8"))
    # streamstats gives a sliding window. The default uses fixed time buckets, which can
    # split one burst in two and miss it.
    SplunkBackend(pipeline).convert(collection, correlation_method="streamstats")
    return {
        name: rule.get_conversion_result()[0].strip() + "\n"
        for name, rule in detections(collection).items()
        if name not in HANDWRITTEN
    }


def write_queries(rules_dir, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    queries = build_queries(rules_dir)
    for name, query in queries.items():
        (out_dir / f"{name}.spl").write_text(query, encoding="utf-8", newline="\n")
    return sorted(queries)


def check_queries(rules_dir, out_dir):
    """Return a list of committed queries that are missing or out of date."""
    problems = []
    for name, query in build_queries(rules_dir).items():
        path = out_dir / f"{name}.spl"
        if not path.exists():
            problems.append(f"{name}: no query file")
        elif path.read_text(encoding="utf-8") != query:
            problems.append(f"{name}: query is out of date, run: python detect.py convert")
    problems += [f"{n}: no query file" for n in sorted(HANDWRITTEN) if not (out_dir / f"{n}.spl").exists()]
    return problems
