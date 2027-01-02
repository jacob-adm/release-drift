# SPDX-License-Identifier: Apache-2.0
"""Measure `lockfile --type both` against the default on the pinned PyPI pairs.

    python3 benchmark/lockfile_both.py benchmark/noise-pairs.json OUT.json

Each pair is a one-line requirements file, so the result is that of an ordinary single upgrade.
Downloads about 1.2 GB into a temporary directory and removes each pair when it is done."""

import collections
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(pair, kind):
    with tempfile.TemporaryDirectory() as tmp:
        files = []
        for side in ("old", "new"):
            files.append(os.path.join(tmp, side + ".txt"))
            with open(files[-1], "w") as fh:
                fh.write("%s==%s\n" % (pair["name"], pair[side]))
        cache = os.path.join(tmp, "cache")
        proc = subprocess.run([sys.executable, "-m", "release_drift", "lockfile", "--audit-json", "--type", kind,
                               "--cache", cache] + files, stdout=subprocess.PIPE, cwd=ROOT)
        result = json.loads(proc.stdout)
        size = sum(os.path.getsize(os.path.join(d, f)) for d, _, names in os.walk(cache) for f in names)
    count = collections.Counter((f["rule"], f["severity"]) for f in result["findings"] if f["severity"] != "info")
    return {"exit": result["exit"], "bytes": size, "errors": [e["message"] for e in result["errors"]],
            "findings": [[rule, severity, n] for (rule, severity), n in sorted(count.items())]}


def worst(result):
    found = {severity for _, severity, _ in result["findings"]}
    return "high" if "high" in found else "error" if result["errors"] else "medium" if found else "nothing"


def main():
    with open(sys.argv[1]) as fh:
        pairs = [p for p in json.load(fh) if p["registry"] == "pypi"]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(lambda p: dict(p, sdist=run(p, "sdist"), both=run(p, "both")), pairs))
    with open(sys.argv[2], "w") as fh:
        json.dump(rows, fh, indent=1)
        fh.write("\n")
    for kind in ("sdist", "both"):
        print(kind, dict(collections.Counter(worst(r[kind]) for r in rows)),
              "MB:", sum(r[kind]["bytes"] for r in rows) // 10 ** 6)


if __name__ == "__main__":
    main()
