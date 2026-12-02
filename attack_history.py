"""Group known exploited vulnerabilities by year added and attack vector."""
import json
import math
from collections import Counter
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parent / "data" / "attack_vectors.json"

# Order is fixed so that each attack vector always keeps the same colour.
SERIES = [
    ("NETWORK", "Network"),
    ("LOCAL", "Local"),
    ("ADJACENT", "Adjacent network"),
    ("PHYSICAL", "Physical"),
    ("UNKNOWN", "Not scored"),
]


def load_attack_vectors(path=DATA_FILE):
    """Return the saved NVD lookup, or None if it is missing or unreadable."""
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def axis_step(highest):
    """Return a round gridline step that gives at most five steps."""
    magnitude = 1
    while True:
        for factor in (1, 2, 5):
            if factor * magnitude * 5 >= highest:
                return factor * magnitude
        magnitude *= 10


def network_share(rows):
    """Return the percentage of scored entries that are exploitable by network."""
    network = sum(row["counts"]["NETWORK"] for row in rows)
    scored = sum(row["total"] - row["counts"]["UNKNOWN"] for row in rows)
    return round(100 * network / scored) if scored else None


def build_history(catalog, lookup):
    """Return the chart data, or None if there is nothing to draw."""
    if not catalog or not lookup:
        return None

    names = {key for key, _ in SERIES}
    by_year = {}
    for item in catalog:
        year = item["date"][:4]
        if not year.isdigit():
            continue
        vector = lookup["vectors"].get(item["cve_id"], "UNKNOWN")
        by_year.setdefault(year, Counter())[vector if vector in names else "UNKNOWN"] += 1
    if not by_year:
        return None

    years = [
        {"year": year, "counts": counts, "total": sum(counts.values())}
        for year, counts in sorted(by_year.items())
    ]
    highest = max(row["total"] for row in years)
    step = axis_step(highest)
    top = step * math.ceil(highest / step)
    return {
        "series": SERIES,
        "years": years,
        "axis_max": top,
        "ticks": list(range(0, top + 1, step)),
        "latest_year": years[-1]["year"],
        "latest_share": network_share(years[-1:]),
        "earlier_share": network_share(years[:-1]),
        "retrieved": lookup["retrieved"],
    }
