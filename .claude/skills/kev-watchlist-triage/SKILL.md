---
name: kev-watchlist-triage
description: Write a weekly vulnerability report that triages the dashboard watchlist against the CISA KEV catalog. Use when asked for a weekly report, watchlist triage, or what is new or overdue for watched products.
---
# KEV watchlist triage

Run from the project folder, with its virtual environment active:

    python .claude/skills/kev-watchlist-triage/scripts/weekly_report.py --username NAME

Options: `--as-of YYYY-MM-DD` (default today), `--days N` (default 7),
`--output PATH` (default `reports/weekly-<date>.md`).

1. Ask for the dashboard username if it is not given.
2. Run the script. Do not parse the feed by hand or with shell text tools.
3. If the script fails, report the error. Never write report rows yourself.
4. Check that the counts printed by the script match the report's headings.
5. Summarize the new matches first, then overdue ones, using only report rows.

The report lists current catalog entries. It cannot tell whether an overdue
item has already been patched.
