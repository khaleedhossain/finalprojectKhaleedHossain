# Cybersecurity Vulnerability Dashboard

This project is a simple Flask application for tracking public cybersecurity vulnerabilities. It uses one data source, the CISA Known Exploited Vulnerabilities (KEV) feed, and gives users a dashboard to review recent issues, filter by vendor, and save watchlist items. It also includes a MCP server and an Agent Skill.

## Problem and need

The KEV catalog lists flaws that attackers are already using, but it is long and
not tailored to any one environment. This dashboard shows which entries match the
products you run, which are linked to ransomware and which are past their due date.

## Features

- User registration and login
- Recent KEV entries, with vendor and product filtering
- Saved watchlist, with ranked matches and overdue flags
- Vendor detail pages
- Chart of catalog additions by year, split by known ransomware use
- MCP server and an Agent Skill

## Why CISA KEV and Flask

KEV is free, needs no key and includes due dates and ransomware status. One feed
avoids rate limits and a second data pipeline. Flask suits an application with a
few pages and one feed, and keeps every route easy to explain.

## Project structure

- `app.py` - Flask web application
- `kev.py` - feed download, filtering, matching, ranking and chart data
- `mcp_server.py` - MCP server
- `.claude/skills/kev-watchlist-triage/` - Agent Skill
- `templates/`, `static/` - pages and styles
- `tests/` - unit tests

## Local setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then set SECRET_KEY
python app.py
```

Open http://127.0.0.1:5000. The SQLite database `app.db` is created on first run.
Generate a secret key with `python -c "import secrets; print(secrets.token_hex(32))"`.

## Tests

```bash
python -m unittest discover -s tests
```

## MCP server

The MCP package is included in `requirements.txt`.

```bash
claude mcp add vuln-dashboard -- /absolute/path/to/final_project/.venv/bin/python /absolute/path/to/final_project/mcp_server.py
```

Tools: list recent vulnerabilities, search by vendor, search by product and
summarize recent alerts.

## Agent Skill

[kev-watchlist-triage](.claude/skills/kev-watchlist-triage/SKILL.md) writes a
weekly report of new and overdue watchlist matches. Start Claude Code in this
folder and ask for a weekly report, or run it directly:

```bash
python .claude/skills/kev-watchlist-triage/scripts/weekly_report.py --username NAME
```

Reports are saved in `reports/`. The skill began in the INF601 Hermes Lab.

## Deployment (PythonAnywhere)

These steps are planned and have not yet been verified on a live account. Free
accounts restrict outbound requests, so first confirm that `www.cisa.gov` is
reachable from your account.

1. Open a Bash console and clone the repository.
2. Create a virtual environment and install dependencies:
   `python3 -m venv ~/venv && ~/venv/bin/pip install -r requirements.txt`
3. Check the feed:
   `~/venv/bin/python -c "import kev; print(len(kev.fetch_catalog() or []))"`
   A result of 0 means the feed is not reachable.
4. On the **Web** tab, add a web app with manual configuration, using the same
   Python version, and set the virtualenv to `/home/USERNAME/venv`.
5. Create `.env` in the project folder with a new `SECRET_KEY`. Never commit it.
6. Replace the WSGI configuration file's contents with:

   ```python
   import sys
   sys.path.insert(0, "/home/USERNAME/PATH/TO/final_project")
   from app import app as application
   ```

7. Add a static files mapping from `/static/` to the project's `static` folder,
   enable **Force HTTPS** and reload the web app.
8. Test: open `/health`, register, log in, add a watch item and check matches.

To update, run `git pull`, reinstall requirements if they changed and reload.

## Known limitations

- Forms do not yet have CSRF protection, and removing a watch item uses a link.
- The feed is downloaded on each page load; caching is not implemented.
- "Overdue" means the CISA due date has passed. The app does not track patching.
