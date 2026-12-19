"""Enforce CB's own scan policy on the just-built executable."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TEST_REVIEW = ("review", "--include-tests")
SCANS = (
    ("review",),
    ("summary",),
    ("dead",),
    ("duplication",),
    ("quality", "--structure"),
    TEST_REVIEW,
    ("dead", "--include-tests"),
)

# These migration inputs deliberately exercise both effective modes.
DART_FIXTURE = "tests/fixtures/compatibility/v0.16.0/lib/main.dart"
FIXTURES = Counter([
    ("ts-inner-html", "tests/fixtures/compatibility/migration-v0.16.0/view.tsx", 1, "report"),
    ("tab-indent", DART_FIXTURE, 2, "count"),
    ("dart-print", DART_FIXTURE, 2, "count"),
])


def count_errors(report):
    modes = Counter(item["mode"] for item in report["findings"])
    counts = (report["actionableFindingCount"], report["advisorySummary"]["total"],
              report["detailedFindingCount"])
    details = (modes["report"], modes["count"], len(report["findings"]))
    if counts != details:
        return [f"actionable, advisory, detailed counts {counts} disagree with findings {details}"]
    return []


def problems(scan, report):
    if report["schemaVersion"] != 3 or report["command"] != scan[0]:
        return ["wrong report command or schema"]
    if report["manifest"]["status"] != "complete" or report["files"] <= 0:
        return ["incomplete or empty scan"]

    expected = FIXTURES if scan == TEST_REVIEW else Counter()
    actual = Counter(
        (item["code"], item["path"], item["line"], item["mode"])
        for item in report["findings"]
    )
    errors = count_errors(report)
    for label, difference in (("unexpected", actual - expected), ("missing", expected - actual)):
        for code, path, line, mode in difference.elements():
            errors.append(f"{label} {code} ({mode}) at {path}:{line}")
    return errors


def scan_report(binary, scan, review_report):
    if review_report and scan == ("review",):
        return json.loads(review_report.read_bytes())
    raw = subprocess.check_output([
        binary, *scan, "--root", ROOT, "--advisory", "--all-findings",
        "--verbose", "--no-cache", "--format=json",
    ], cwd=ROOT, timeout=180)
    if review_report:
        name = "-".join(arg.lstrip("-") for arg in scan)
        review_report.with_name(f"{name}.json").write_bytes(raw)
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--review-report", type=Path,
                        help="Reuse the Action's JSON and save other reports alongside it")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    failed = False
    for scan in SCANS:
        label = " ".join(scan)
        try:
            report = scan_report(binary, scan, args.review_report)
            errors = problems(scan, report)
            print(f"{label} scanned {report['files']} files")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            errors = [str(error)]
        for error in errors:
            print(f"{label} failed — {error}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
