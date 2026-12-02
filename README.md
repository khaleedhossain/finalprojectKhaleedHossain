# Cybersecurity Vulnerability Dashboard

This project is a simple Flask application for tracking public cybersecurity vulnerabilities. It uses a real vulnerability feed and gives users a dashboard to review recent issues, filter by vendor, and save watchlist items. It also includes a small MCP server for AI-driven vulnerability lookup.

## Features

- User login and registration
- Dashboard with recent vulnerability data
- Chart comparing attack vectors by the year CISA added each vulnerability
- Filter and search by vendor or product
- Saved watchlist items, with a detail page for each watched vendor
- MCP tools to list recent vulnerabilities, search by vendor or product, and summarize recent alerts
- SQLite database for persistent storage

## Project Structure

- `app.py` - Flask web application
- `mcp_server.py` - MCP server exposing vulnerability tools
- `templates/` - HTML pages
- `static/` - CSS styles
- `app.db` - SQLite database generated when the app runs

## Setup

1. Open a terminal in this folder.
2. Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

3. Install the main app dependencies:

```bash
pip install -r requirements.txt
```

4. If you want the optional MCP server as well, install the extra package:

```bash
pip install 'mcp>=1.0,<2'
```

5. Copy the environment template if needed:

```bash
cp .env.example .env
```

6. Run the Flask app:

```bash
python app.py
```

Then open http://127.0.0.1:5000 in your browser.

## Attack vector data

The history chart combines the live CISA feed with CVSS attack vectors from the
[NVD](https://nvd.nist.gov/), saved in `data/attack_vectors.json`. Refresh that
file occasionally (it can take a few minutes):

```bash
python update_attack_vectors.py
```

Newer vulnerabilities show as "Not scored" until the file is refreshed. This
product uses the NVD API but is not endorsed or certified by the NVD.

## Step-by-step build process

### 1. Create the project structure
Create the app, templates, and static folders first.

### 2. Build the Flask app
Set up the Flask project, configure SQLite, and create the login database models.

### 3. Connect to a real API
Use the CISA Known Exploited Vulnerabilities feed to fetch live vulnerability data.

### 4. Build the dashboard
Display a list of recent vulnerabilities and allow users to add products to a watchlist.

### 5. Add basic authentication
Create a register and login flow using Flask-Login.

### 6. Add the AI component
Use FastMCP to expose a small set of tools for searching and summarizing vulnerabilities.

### 7. Test the app
Run the app locally and verify that the dashboard loads and the login flow works.

## MCP setup

The dashboard itself does not require MCP to run. The MCP server is a separate optional component for the AI requirement.

To run the MCP server separately:

```bash
pip install 'mcp>=1.0,<2'
python mcp_server.py
```

If you want to register it with Claude Code, use a command similar to:

```bash
claude mcp add vuln-dashboard -- python /absolute/path/to/final_project/mcp_server.py
```

## Technical notes

- The app uses SQLite for simplicity and quick setup.
- The vulnerability feed is provided by CISA and is served over HTTP.
- `mcp_server.py` is intentionally small so it is easy to understand and maintain.
- No secret API key is required for the public CISA feed.

## Recommended next steps

- Add filtering by severity or date
- Add a user profile page
- Add a search box for custom vendor names
- Add unit tests for auth and dashboard features
