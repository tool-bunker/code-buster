"""Measure full and cached CLI scans on an unchanged repository."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time


def scan(binary, root, cache, warm):
    args = [binary, "summary", "--root", root, "--format", "json", "--verbose",
            "--advisory", "--all-findings", "--cache-dir", cache]
    start = time.perf_counter()
    output = subprocess.run(args, check=True, stdout=subprocess.PIPE)
    elapsed = (time.perf_counter() - start) * 1000
    report = json.loads(output.stdout)
    manifest = report["manifest"]
    if manifest["status"] != "complete" or not report["files"]:
        raise ValueError("benchmark requires a complete, nonempty scan")
    hits = manifest["cache"]
    if hits["graphHit"] != warm or hits["findingsHit"] != warm:
        raise ValueError(f"unexpected cache state: {hits}")
    # Discard timings and cache metadata but retain all finding evidence.
    digest = hashlib.sha256(json.dumps(report["findings"], sort_keys=True).encode()).hexdigest()
    return elapsed, {
        "sourceHash": manifest["sourceHash"], "configHash": manifest["configHash"],
        "files": report["files"], "actionable": report["actionableFindingCount"],
        "advisory": report["advisorySummary"]["total"], "findingsHash": digest,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--binary", type=Path, default=Path("target/release/cb"))
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    binary = args.binary.resolve(strict=True)
    result = {"platform": platform.platform(),
              "version": subprocess.check_output([binary, "version"], text=True).splitlines()[0]}
    samples = {"cold": [], "warm": []}
    reference = None
    for _ in range(args.runs):
        with tempfile.TemporaryDirectory() as cache:
            for name in samples:
                elapsed, summary = scan(binary, args.root, cache, name == "warm")
                if reference is not None and reference != summary:
                    raise ValueError("sources, configuration or findings changed between runs")
                reference = summary
                samples[name].append(round(elapsed, 2))
    result["scan"] = reference
    result["samplesMs"] = samples
    result["medianMs"] = {k: statistics.median(v) for k, v in samples.items()}
    if sys.platform in ("darwin", "linux"):
        import resource
        rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        result["peakRssBytes"] = rss if sys.platform == "darwin" else rss * 1024
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
