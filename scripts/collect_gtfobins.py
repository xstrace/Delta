#!/usr/bin/env python3
"""Automated extractor for GTFOBins Unix binary abuse capabilities.

Fetches the official GTFOBins repository tarball, parses YAML frontmatter
metadata (function names only—no offensive payloads), and maps each binary to
Delta's practical Linux detection domains.
"""

from __future__ import annotations

import csv
import io
import sys
import tarfile
import urllib.request
from pathlib import Path
from typing import List, Set

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT_CSV = ROOT / "research" / "catalogs" / "techniques" / "gtfobins_index.csv"
TARBALL_URL = "https://github.com/GTFOBins/GTFOBins.github.io/archive/refs/heads/master.tar.gz"
USER_AGENT = "Delta-Sigma-Catalog-Collector/1.0"


def map_domains(funcs: Set[str]) -> List[str]:
    domains: List[str] = []
    if funcs & {"reverse-shell", "bind-shell"}:
        domains.append("Reverse Shell")
    if funcs & {"privilege-escalation", "shell", "command", "library-load", "inherit"}:
        domains.append("Privilege Escalation")
    if funcs & {"upload", "file-read"}:
        domains.append("Data Exfiltration")
    if funcs & {"download", "file-write"}:
        domains.append("App Exploitation / Staging")
    return domains


def compute_priority(funcs: Set[str]) -> str:
    if funcs & {"reverse-shell", "privilege-escalation", "library-load", "upload"}:
        return "P0"
    if funcs & {"shell", "command", "download"}:
        return "P1"
    return "P2"


def main() -> int:
    print("[*] Fetching official GTFOBins tarball...", flush=True)
    req = urllib.request.Request(TARBALL_URL, headers={"User-Agent": USER_AGENT})
    raw_tar = urllib.request.urlopen(req, timeout=30).read()
    tf = tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz")

    rows = []
    for member in tf.getmembers():
        if "/_gtfobins/" not in member.name or not member.isfile():
            continue
        binary = Path(member.name).stem
        content = tf.extractfile(member).read().decode("utf-8", errors="replace")
        parts = content.split("---")
        if len(parts) < 2:
            continue
        doc = yaml.safe_load(parts[1]) or {}
        fn_dict = doc.get("functions") or {}
        funcs = set(fn_dict.keys())
        if not funcs:
            continue
        domains = map_domains(funcs)
        rows.append(
            {
                "priority": compute_priority(funcs),
                "binary_name": binary,
                "function_count": len(funcs),
                "gtfobins_functions": "; ".join(sorted(funcs)),
                "mapped_domains": "; ".join(domains),
                "reference_url": f"https://gtfobins.github.io/gtfobins/{binary}/",
            }
        )

    prio_rank = {"P0": 0, "P1": 1, "P2": 2}
    rows.sort(key=lambda r: (prio_rank[r["priority"]], -r["function_count"], r["binary_name"]))

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "priority",
        "binary_name",
        "function_count",
        "gtfobins_functions",
        "mapped_domains",
        "reference_url",
    ]
    with OUT_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"    -> Exported {len(rows)} GTFOBins binaries to {OUT_CSV}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
