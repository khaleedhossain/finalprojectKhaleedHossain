# INF601 - Advanced Programming in Python
# Khaleed Hossain
# Final Project
"""Write a weekly triage report for one user's watchlist."""
import argparse
import sqlite3
import sys
from datetime import date, timedelta
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(PROJECT))

from kev import fetch_catalog, match_watchlist  # noqa: E402


def read_watchlist(database, username):
    """Return one user's (vendor, product) pairs without changing the database."""
    connection = sqlite3.connect(f"{Path(database).resolve().as_uri()}?mode=ro", uri=True)
    try:
        return connection.execute(
            "SELECT DISTINCT w.vendor, w.product FROM watch_item w "
            "JOIN user u ON u.id = w.user_id WHERE u.username = ? ORDER BY 1, 2",
            (username,),
        ).fetchall()
    finally:
        connection.close()


def table(rows):
    """Return matches as a Markdown table, or a note if there are none."""
    if not rows:
        return "None.\n"
    lines = ["| CVE | Vendor | Product | Added | Due | Ransomware |",
             "|---|---|---|---|---|---|"]
    for row in rows:
        cells = [row[key].replace("|", "/") for key in
                 ("cve_id", "vendor", "product", "date", "due_date", "ransomware")]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def build_report(records, watchlist, as_of, days):
    """Return (report text, new matches, overdue matches) as of a date."""
    start = (date.fromisoformat(as_of) - timedelta(days=days)).isoformat()
    known = [item for item in records if item["date"] <= as_of]
    matches = match_watchlist(known, watchlist, as_of)
    new = [item for item in matches if item["date"] > start]
    overdue = [item for item in matches if item["overdue"]]
    text = (f"# Weekly vulnerability report, {as_of}\n\n"
            f"Watched products: {len(watchlist)}. Total matches: {len(matches)}.\n\n"
            f"## New in the past {days} days ({len(new)})\n\n{table(new)}\n"
            f"## Past due date ({len(overdue)})\n\n{table(overdue)}")
    return text, new, overdue


def main():
    """Read the watchlist, download the feed and save the report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", required=True)
    parser.add_argument("--database", default=PROJECT / "app.db")
    parser.add_argument("--as-of", default=date.today().isoformat())
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--output")
    args = parser.parse_args()

    if not Path(args.database).is_file():
        sys.exit(f"No database at {args.database}")
    watchlist = read_watchlist(args.database, args.username)
    if not watchlist:
        sys.exit(f"No watch items for user {args.username!r}")
    records = fetch_catalog()
    if records is None:
        sys.exit("Could not download the CISA KEV feed")

    text, new, overdue = build_report(records, watchlist, args.as_of, args.days)
    output = Path(args.output) if args.output else PROJECT / "reports" / f"weekly-{args.as_of}.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text)
    print(f"{len(new)} new, {len(overdue)} overdue. Saved to {output}")


if __name__ == "__main__":
    main()
