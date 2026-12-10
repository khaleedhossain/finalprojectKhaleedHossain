"""CISA Known Exploited Vulnerabilities (KEV) feed, matching and ranking."""
import math
from collections import Counter

import requests

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's own copy of the same file on GitHub. PythonAnywhere's free plan can
# reach GitHub but not cisa.gov, so this is tried if the main feed fails.
MIRROR_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/"
    "known_exploited_vulnerabilities.json"
)

# Order is fixed so that each chart series always keeps the same colour.
SERIES = [("ransomware", "Known ransomware use"), ("other", "No known ransomware use")]


def parse_feed(data):
    """Turn the feed's JSON into records, newest first."""
    records = [
        {
            "cve_id": item.get("cveID", "Unknown"),
            "vendor": item.get("vendorProject", "Unknown"),
            "product": item.get("product", "Unknown"),
            "date": item.get("dateAdded", ""),
            "description": item.get("shortDescription", "No summary available."),
            "due_date": item.get("dueDate", ""),
            "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
        }
        for item in data.get("vulnerabilities", [])
    ]
    return sorted(records, key=lambda record: record["date"], reverse=True)


def fetch_catalog():
    """Download the whole catalog. Returns None if both sources fail."""
    for url in (FEED_URL, MIRROR_URL):
        try:
            response = requests.get(url, timeout=12)
            response.raise_for_status()
            return parse_feed(response.json())
        except (requests.RequestException, ValueError, AttributeError):
            continue
    return None


def filter_records(records, vendor="", product=""):
    """Return records whose vendor and product contain the text, ignoring case."""
    vendor, product = vendor.strip().lower(), product.strip().lower()
    return [
        item for item in records
        if vendor in item["vendor"].lower() and product in item["product"].lower()
    ]


def rank(records):
    """Order by known ransomware use, then newest date added, then CVE ID."""
    ordered = sorted(records, key=lambda item: item["cve_id"])
    ordered.sort(key=lambda item: item["date"], reverse=True)
    ordered.sort(key=lambda item: item["ransomware"] != "Known")
    return ordered


def match_watchlist(records, watchlist, today):
    """Return ranked records that match any (vendor, product) pair.

    The vendor must match exactly and the product must contain the watched
    product, both ignoring case. Each match is marked overdue if its due date
    is before today (an ISO date string).
    """
    pairs = [(vendor.strip().lower(), product.strip().lower())
             for vendor, product in watchlist]
    matches = [
        dict(item, overdue=bool(item["due_date"]) and item["due_date"] < today)
        for item in records
        if any(item["vendor"].lower() == vendor and product in item["product"].lower()
               for vendor, product in pairs)
    ]
    return rank(matches)


def axis_step(highest):
    """Return a round gridline step that gives at most five steps."""
    magnitude = 1
    while True:
        for factor in (1, 2, 5):
            if factor * magnitude * 5 >= highest:
                return factor * magnitude
        magnitude *= 10


def build_history(records):
    """Return chart data for additions per year, or None if there is none."""
    by_year = {}
    for item in records:
        year = item["date"][:4]
        if year.isdigit():
            key = "ransomware" if item["ransomware"] == "Known" else "other"
            by_year.setdefault(year, Counter())[key] += 1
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
    }
