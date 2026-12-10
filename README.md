# Cybersecurity Vulnerability Dashboard

**Live site:** https://khaleedhossain.pythonanywhere.com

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
claude mcp add vuln-dashboard -- /absolute/path/to/Final_project/.venv/bin/python /absolute/path/to/Final_project/mcp_server.py
```

Tools: list recent vulnerabilities, search by vendor, search by product and
summarize recent alerts. Run `claude mcp list` to confirm it is connected, then
ask Claude Code, for example, "What Cisco vulnerabilities were added recently?"

## Agent Skill

[kev-watchlist-triage](.claude/skills/kev-watchlist-triage/SKILL.md) writes a
weekly report of new and overdue watchlist matches. Start Claude Code in this
folder and ask for a weekly report, or run it directly:

```bash
python .claude/skills/kev-watchlist-triage/scripts/weekly_report.py --username NAME
```

Reports are saved in `reports/`. The skill began in the INF601 Hermes Lab.

## Deployment (PythonAnywhere)

The app is deployed at https://khaleedhossain.pythonanywhere.com using these steps.

PythonAnywhere's free plan blocks outbound requests to `www.cisa.gov`. When the
main feed fails, `kev.py` downloads the same file from CISA's own GitHub copy
(`cisagov/kev-data`), which free accounts can reach. That copy can be up to a day
behind the main feed.

1. Open a Bash console and clone the repository:
   `git clone https://github.com/khaleedhossain/finalprojectKhaleedHossain.git`
   then `cd finalprojectKhaleedHossain`.
2. Create a virtual environment and install dependencies:
   `python3 -m venv ~/venv && ~/venv/bin/pip install -r requirements.txt`
3. Check the feed:
   `~/venv/bin/python -c "import kev; print(len(kev.fetch_catalog() or []))"`
   A result of 0 means neither source is reachable.
4. On the **Web** tab, add a web app with manual configuration, using the same
   Python version, and set the virtualenv to `/home/USERNAME/venv`.
5. Create `.env` in the project folder with a new `SECRET_KEY`. Never commit it.
6. Replace the WSGI configuration file's contents with:

   ```python
   import sys
   sys.path.insert(0, "/home/USERNAME/finalprojectKhaleedHossain")
   from app import app as application
   ```

7. Add a static files mapping from `/static/` to the project's `static` folder,
   enable **Force HTTPS** and reload the web app.
8. Test: open `/health`, register, log in, add a watch item and check matches.

To update, run `git pull`, reinstall requirements if they changed and reload.

## Security

- Passwords are stored as salted hashes (Werkzeug).
- Every POST form carries a CSRF token (Flask-WTF), and watch items are removed
  with a POST request, not a link.
- `SECRET_KEY` comes from `.env`, which is not committed. Debug mode is off
  unless `FLASK_DEBUG=1` is set.

## Known limitations

- The feed is downloaded on each page load; caching is not implemented.
- "Overdue" means the CISA due date has passed. The app does not track patching.

## Instructor feedback and how I applied it

The outline was approved with required changes for the graduate level:

| Feedback | What I changed |
|---|---|
| Add an Agent Skill alongside the MCP server | Added the `kev-watchlist-triage` skill, which writes a weekly report of new and overdue watchlist matches |
| Plan a public deployment with instructions | Added PythonAnywhere deployment steps to this README |
| Pick one API and say why | Removed the NVD attack-vector data and kept only CISA KEV (free, no key, no rate limits) |
| Say why Flask | Added the reason above and to the outline |

I also dropped severity filtering, because KEV has no severity score, and added
ranked, overdue watchlist matches instead. The commit history shows the project
before the feedback (`cd7902f`) and each change after it.

## AI Usage

I wrote the first version of the dashboard myself: the Flask app, the login and
watchlist forms, the templates and the MCP server.

I used Claude Code (Anthropic) to revise the project after the instructor's
feedback. Claude Code wrote:

- the change to CISA KEV as the only data source (`kev.py`), with vendor and
  product filtering, ranked watchlist matches and overdue flags
- the `kev-watchlist-triage` Agent Skill and its report script, adapted from the
  skill I built with the Hermes agent in the Hermes Lab
- the unit tests and the CSRF protection
- this README and `CODE_AND_PROJECT_WALKTHROUGH.md`

I also used Claude to help word the revised project outline, which I then edited
down to one page. I ran the app, the tests, the MCP server and the skill myself,
and I reviewed the code so I can explain how each part works.
