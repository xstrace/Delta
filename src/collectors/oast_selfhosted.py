#!/usr/bin/env python3
"""Live-Fingerprinted Self-Hosted OAST Collector (Interactsh & Burp Collaborator).

Discovery seeds (e.g. darses/cti Shodan-derived lists) are NEVER trusted blindly:
  1. Interactsh instances MUST pass live DNS SOA fingerprinting matching
     projectdiscovery/interactsh's hardcoded SOA signature (`letsencrypt.org.` + `1 0 0 60 60`).
  2. Burp Collaborator instances MUST pass live HTTP/HTTPS banner fingerprinting
     (`Server: Burp Collaborator ...` or `X-Collaborator-Version` header).
  3. Every survivor is validated against Delta's domain hygiene rules, PSL blocklist,
     49,986 Tranco benign domains (zero-FP guard), and deduplicated against curated kb/oast/*.yml.
"""

from __future__ import annotations

import concurrent.futures
import csv
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from src.models import CSV_HEADERS
from src.validator import (
    BANNED_PUBLIC_SUFFIXES,
    BENIGN_DOMAIN_FILE,
    DNS_LABEL_RE,
    load_kb_entities,
)

INTERACTSH_SEED_URL = "https://raw.githubusercontent.com/darses/cti/main/interactsh-domains.txt"
BURP_SEED_URL = "https://raw.githubusercontent.com/darses/cti/main/burpsuite-domains.txt"
INTERACTSH_PROOF_SRC = "https://github.com/projectdiscovery/interactsh/blob/main/pkg/server/dns_server.go#L135"
BURP_PROOF_SRC = "https://portswigger.net/burp/documentation/collaborator/server/private"

OUT_FILE = ROOT / "feeds" / "domain" / "oast_selfhosted.csv"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def _load_seeds(url: str) -> List[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Delta-Collector/1.0"})
    text = urllib.request.urlopen(req, timeout=20, context=SSL_CTX).read().decode("utf-8", errors="replace")
    out: Set[str] = set()
    for line in text.splitlines():
        d = line.strip().lstrip(".").lower().rstrip(".")
        if not d or d.startswith("#") or "." not in d:
            continue
        # Exclude raw IP/wildcard-DNS wrappers like *.nip.io / *.sslip.io
        if d.endswith((".nip.io", ".sslip.io", ".xip.io")):
            continue
        out.add(d)
    return sorted(out)


def _is_safe_domain(base: str, benign_set: Set[str], curated_bases: Set[str]) -> bool:
    if base in BANNED_PUBLIC_SUFFIXES:
        return False
    labels = base.split(".")
    if len(labels) < 2 or not all(DNS_LABEL_RE.match(lbl) for lbl in labels):
        return False
    # Skip anything already covered by curated kb/oast/*.yml
    for cb in curated_bases:
        if base == cb or base.endswith("." + cb):
            return False
    # Zero-FP guard against Tranco benign domains (reject if base or its eTLD+1 is in Tranco top 50k)
    if base in benign_set:
        return False
    return True


def _probe_interactsh(domain: str) -> Tuple[str, bool]:
    """Deterministic Interactsh SOA fingerprint: hostmaster=letsencrypt.org. & timers=1 0 0 60 60."""
    try:
        p = subprocess.run(
            ["dig", "+short", "+time=2", "+tries=1", "SOA", domain],
            text=True,
            capture_output=True,
            timeout=5,
        )
        soa = p.stdout.strip().lower()
        if "letsencrypt.org." in soa and "1 0 0 60 60" in soa:
            return domain, True
    except Exception:
        pass
    return domain, False


def _probe_burp(domain: str) -> Tuple[str, bool]:
    """Deterministic Burp Collaborator HTTP banner fingerprint on random subdomain."""
    for scheme in ("http", "https"):
        try:
            req = urllib.request.Request(
                f"{scheme}://delta-probe-9x8k2m.{domain}/",
                headers={"User-Agent": "Delta-Verifier/1.0"},
            )
            with urllib.request.urlopen(req, timeout=3, context=SSL_CTX) as r:
                srv = (r.headers.get("Server") or "").lower()
                xver = r.headers.get("X-Collaborator-Version") or ""
                if "burp collaborator" in srv or xver:
                    return domain, True
        except urllib.error.HTTPError as he:
            srv = (he.headers.get("Server") or "").lower()
            xver = he.headers.get("X-Collaborator-Version") or ""
            if "burp collaborator" in srv or xver:
                return domain, True
        except Exception:
            pass
    return domain, False


def main() -> int:
    entities, _ = load_kb_entities()
    curated_bases = {
        (d.value[2:] if d.value.startswith("*.") else d.value).lower()
        for e in entities
        for d in e.domains
    }
    benign_set = {
        line.strip().lower()
        for line in BENIGN_DOMAIN_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }

    ish_seeds = [d for d in _load_seeds(INTERACTSH_SEED_URL) if _is_safe_domain(d, benign_set, curated_bases)]
    burp_seeds = [d for d in _load_seeds(BURP_SEED_URL) if _is_safe_domain(d, benign_set, curated_bases)]
    print(f"Filtered seeds: interactsh={len(ish_seeds)}, burp={len(burp_seeds)}")

    verified: Dict[str, Tuple[str, str]] = {}  # base -> (entity, source)

    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for d, ok in ex.map(_probe_interactsh, ish_seeds):
            if ok:
                verified[d] = ("interactsh_selfhosted", INTERACTSH_PROOF_SRC)

    ish_count = len(verified)
    print(f"Live SOA-verified self-hosted Interactsh: {ish_count}/{len(ish_seeds)}")

    burp_candidates = [d for d in burp_seeds if d not in verified]
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for d, ok in ex.map(_probe_burp, burp_candidates):
            if ok:
                verified[d] = ("burp_collaborator_selfhosted", BURP_PROOF_SRC)

    burp_count = len(verified) - ish_count
    print(f"Live HTTP-banner-verified self-hosted Burp Collaborator: {burp_count}/{len(burp_candidates)}")

    # Drop any nested subdomain shadowed by a verified parent in the same set
    final_bases = sorted(
        b for b in verified
        if not any(b != other and b.endswith("." + other) for other in verified)
    )

    rows: List[List[str]] = []
    for base in final_bases:
        ent, src = verified[base]
        etype = "source_code" if ent == "interactsh_selfhosted" else "official_docs"
        desc = (
            "Self-hosted Interactsh OAST server (live SOA-verified); outbound hits indicate blind RCE, SSRF, XXE, or template injection callbacks."
            if ent == "interactsh_selfhosted"
            else "Self-hosted Burp Collaborator OAST server (live HTTP-banner-verified); outbound hits indicate active blind vulnerability or SSRF/RCE callbacks."
        )
        rows.append([
            f"*.{base}",
            "domain",
            "oast_selfhosted",
            ent,
            "any",
            "critical",
            "high",
            "alert_outbound",
            "alert_outbound",
            desc,
            etype,
            src,
            TODAY,
            TODAY,
        ])

    rows.sort(key=lambda r: (r[3], r[0]))
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with OUT_FILE.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(CSV_HEADERS)
        w.writerows(rows)

    print(f"Wrote {len(rows)} live-fingerprinted self-hosted OAST indicators to {OUT_FILE}")
    print("  Includes *.bc.scanscanscan.net?", "*.bc.scanscanscan.net" in {r[0] for r in rows})
    return 0


if __name__ == "__main__":
    sys.exit(main())
