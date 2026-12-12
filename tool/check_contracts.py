"""Validate release binary output against local schemas and the 0.16.0 fixture."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/compatibility/v0.16.0"


def validators():
    registry = Registry()
    schemas = {}
    for path in (ROOT / "schemas").glob("*.schema.json"):
        schema = json.loads(path.read_text())
        Draft202012Validator.check_schema(schema)
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
        schemas[path.name.split(".")[0]] = schema
    return {name: Draft202012Validator(schema, registry=registry)
            for name, schema in schemas.items()}


def check_ndjson(report, lines):
    summary, *records = map(json.loads, lines)
    if summary.pop("recordType") != "summary" or any(summary.get(k) != report[k] for k in (
        "schemaVersion", "command", "files", "actionableFindingCount", "detailedFindingCount",
        "sourceMetrics", "advisorySummary",
    )):
        raise ValueError("NDJSON and JSON summaries disagree")
    for record in records:
        if record.pop("schemaVersion") != 3 or record.pop("recordType") != "finding":
            raise ValueError("unexpected NDJSON record")
    if records != report["findings"]:
        raise ValueError("NDJSON and JSON findings disagree")


def check(binary, reports):
    checks = validators()
    for path in reports:
        checks["report-v3"].validate(json.loads(path.read_bytes()))

    def run(command, *args):
        return subprocess.check_output([binary, command, "--root", FIXTURE, "--no-cache", *args])

    ledger = checks["baseline-v2"]
    old = json.loads((FIXTURE / "ledger.json").read_bytes())
    ledger.validate(old)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "baseline.json"
        run("baseline", "--output", path)
        current = json.loads(path.read_bytes())
        ledger.validate(current)
        if [r["fingerprint"] for r in old["entries"]] != [r["fingerprint"] for r in current["entries"]]:
            raise ValueError("0.16.0 baseline fingerprints changed")

    for command in ("review", "summary"):
        args = ["--advisory", "--all-findings", "--verbose"]
        report = json.loads(run(command, *args, "--format", "json"))
        checks["report-v3"].validate(report)
        if report["manifest"]["status"] != "complete" or not report["findings"]:
            raise ValueError("expected complete fixture report with findings")
        metrics = report["sourceMetrics"]
        if sum(metrics["fileCodeLines"].values()) != metrics["codeLines"]:
            raise ValueError("source metrics totals disagree")
        check_ndjson(report, run(command, *args, "--format", "ndjson").splitlines())
    print("Validated schema 3 reports, source metrics, NDJSON parity and schema 2 ledgers.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("reports", type=Path, nargs="*")
    options = parser.parse_args()
    check(options.binary.resolve(strict=True), options.reports)
