"""Save the CVSS attack vector of every known exploited CVE from NVD.

Run `python update_attack_vectors.py` to refresh data/attack_vectors.json.
The NVD download can take a few minutes. A saved NVD response can be passed as
an argument instead of downloading it again.
"""
import json
import sys
from datetime import date
from pathlib import Path

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev"
OUTPUT = Path(__file__).resolve().parent / "data" / "attack_vectors.json"
METRIC_VERSIONS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def attack_vector(cve):
    """Return the attack vector from the newest CVSS 3.x score, else 4.0 or 2.0."""
    metrics = cve.get("metrics", {})
    for version in METRIC_VERSIONS:
        # NVD's own ("Primary") score comes before any other source's score.
        scores = sorted(metrics.get(version, []), key=lambda s: s.get("type") != "Primary")
        if scores:
            data = scores[0]["cvssData"]
            value = data.get("attackVector") or data.get("accessVector")
            return "ADJACENT" if value == "ADJACENT_NETWORK" else value
    return None


def main():
    """Download (or read) the NVD response and write the lookup file."""
    if len(sys.argv) > 1:
        payload = json.loads(Path(sys.argv[1]).read_text())
    else:
        response = requests.get(NVD_URL, timeout=300)
        response.raise_for_status()
        payload = response.json()

    entries = payload["vulnerabilities"]
    if len(entries) < payload["totalResults"]:
        sys.exit("NVD returned only part of the results; nothing was written.")

    vectors = {}
    for entry in entries:
        value = attack_vector(entry["cve"])
        if value:
            vectors[entry["cve"]["id"]] = value

    OUTPUT.parent.mkdir(exist_ok=True)
    retrieved = payload.get("timestamp", date.today().isoformat())[:10]
    OUTPUT.write_text(json.dumps(
        {"retrieved": retrieved, "vectors": vectors}, indent=0, sort_keys=True) + "\n")
    print(f"{len(vectors)} attack vectors saved to {OUTPUT}")


if __name__ == "__main__":
    main()
