from collections import Counter
from datetime import date, timedelta

import requests
from mcp.server.fastmcp import FastMCP

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
mcp = FastMCP("vuln-dashboard")


def fetch_vulns():
    """Fetch all CISA known exploited vulnerabilities, newest first."""
    try:
        response = requests.get(FEED_URL, timeout=12)
        if response.status_code != 200:
            return {"error": f"CISA request failed with status {response.status_code}"}

        items = response.json().get("vulnerabilities", [])
        records = [
            {
                "cve_id": item.get("cveID", "Unknown"),
                "vendor": item.get("vendorProject", "Unknown"),
                "product": item.get("product", "Unknown"),
                "date": item.get("dateAdded", ""),
                "summary": item.get("shortDescription", "No summary available."),
            }
            for item in items
        ]
        return sorted(records, key=lambda record: record["date"], reverse=True)
    except Exception as exc:
        return {"error": f"Could not reach the CISA feed: {exc}"}


def search_by_field(field: str, text: str, limit: int) -> list[dict]:
    """Return the newest records whose field contains the text, ignoring case."""
    records = fetch_vulns()
    if isinstance(records, dict):
        return [records]

    wanted = text.strip().lower()
    if not wanted:
        return [{"error": f"Please give a {field} name to search for."}]

    matches = [item for item in records if wanted in item[field].lower()]
    return matches[: max(limit, 0)]


@mcp.tool()
def list_recent_vulnerabilities(limit: int = 5) -> list[dict]:
    """List the most recent known exploited vulnerabilities from CISA."""
    records = fetch_vulns()
    if isinstance(records, dict):
        return [records]
    return records[: max(limit, 0)]


@mcp.tool()
def search_vulnerabilities_by_vendor(vendor: str, limit: int = 5) -> list[dict]:
    """Return known exploited vulnerabilities for a vendor name."""
    return search_by_field("vendor", vendor, limit)


@mcp.tool()
def search_vulnerabilities_by_product(product: str, limit: int = 5) -> list[dict]:
    """Return known exploited vulnerabilities for a product name."""
    return search_by_field("product", product, limit)


@mcp.tool()
def summarize_recent_alerts(days: int = 30) -> dict:
    """Summarize alerts CISA added in the last given number of days.

    Returns the total, the five vendors with the most alerts and the five
    newest alerts.
    """
    records = fetch_vulns()
    if isinstance(records, dict):
        return records
    if not 1 <= days <= 3650:
        return {"error": "days must be between 1 and 3650."}

    since = (date.today() - timedelta(days=days)).isoformat()
    recent = [item for item in records if item["date"] >= since]
    top_vendors = Counter(item["vendor"] for item in recent).most_common(5)
    return {
        "since": since,
        "total": len(recent),
        "top_vendors": [{"vendor": name, "count": count} for name, count in top_vendors],
        "newest": recent[:5],
    }


if __name__ == "__main__":
    mcp.run()
