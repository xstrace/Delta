"""Zero-dependency DNS-over-HTTPS (DoH) resolver for Delta.

Avoids plaintext UDP/53 DNS queries so running domain audits or OAST
fingerprinting never triggers local/corporate DNS security alerts or
suffers ISP DNS poisoning.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from typing import List, Optional, Tuple

DEFAULT_DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

# DNS record type codes (RFC 1035 / IANA)
RR_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "TXT": 16,
    "AAAA": 28,
}


def doh_query(
    qname: str,
    rtype: str = "A",
    timeout: float = 4.0,
    endpoints: Optional[Tuple[str, ...]] = None,
) -> Tuple[int, List[str]]:
    """Query DNS records via DoH JSON API with automatic fallback.

    Returns (rcode, answers) where rcode=0 is NOERROR, 3 is NXDOMAIN, -1 is transport error.
    """
    env_url = os.environ.get("DELTA_DOH_URL", "").strip()
    urls = (env_url,) if env_url else (endpoints or DEFAULT_DOH_ENDPOINTS)
    want_code = RR_TYPES.get(rtype.upper())

    params = urllib.parse.urlencode({"name": qname, "type": rtype.upper()})
    last_rcode = -1

    for base in urls:
        try:
            req = urllib.request.Request(
                f"{base}?{params}",
                headers={
                    "Accept": "application/dns-json",
                    "User-Agent": "Delta-DoH/1.0",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            rcode = int(data.get("Status", -1))
            last_rcode = rcode
            answers: List[str] = []
            for section in ("Answer", "Authority"):
                for rec in data.get(section) or []:
                    rec_type = rec.get("type")
                    val = str(rec.get("data", "")).strip()
                    if not val:
                        continue
                    # For NS/SOA, Authority section often holds the authoritative SOA/NS on NOERROR/NODATA
                    if section == "Authority" and rtype.upper() not in ("SOA", "NS"):
                        continue
                    if want_code is None or rec_type == want_code or (rtype.upper() == "A" and rec_type == 5):
                        answers.append(val)
                if answers:
                    break
            # Return immediately on authoritative answer or clean NXDOMAIN
            if answers or rcode == 3:
                return rcode, answers
            if rcode == 0:
                return 0, []
        except Exception:
            continue

    return last_rcode, []
