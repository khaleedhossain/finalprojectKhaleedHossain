"""Tests that use a small fake feed and an in-memory database."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(PROJECT / ".claude/skills/kev-watchlist-triage/scripts"))

import kev  # noqa: E402
from app import app, db  # noqa: E402
from weekly_report import build_report  # noqa: E402


def entry(cve, vendor, product, added, due, ransomware="Unknown"):
    return {"cveID": cve, "vendorProject": vendor, "product": product,
            "dateAdded": added, "dueDate": due,
            "knownRansomwareCampaignUse": ransomware}


RECORDS = kev.parse_feed({"vulnerabilities": [
    entry("CVE-1", "Microsoft", "Windows", "2026-11-01", "2026-11-10"),
    entry("CVE-2", "Microsoft", "Windows Server", "2026-11-28", "2099-01-01"),
    entry("CVE-3", "Microsoft", "Windows", "2026-01-01", "2026-01-20", "Known"),
    entry("CVE-4", "Fortinet", "FortiOS", "2025-05-01", "2025-05-20"),
]})


class MatchingTests(unittest.TestCase):
    def test_ranking_and_overdue(self):
        found = kev.match_watchlist(RECORDS, [("microsoft", "windows")], "2026-12-01")
        self.assertEqual([r["cve_id"] for r in found], ["CVE-3", "CVE-2", "CVE-1"])
        self.assertEqual([r["overdue"] for r in found], [True, False, True])

    def test_vendor_must_match_exactly(self):
        self.assertEqual(kev.match_watchlist(RECORDS, [("Micro", "Windows")], "2026-12-01"), [])

    def test_due_today_is_not_overdue(self):
        found = kev.match_watchlist(RECORDS, [("Fortinet", "FortiOS")], "2025-05-20")
        self.assertFalse(found[0]["overdue"])

    def test_history(self):
        years = kev.build_history(RECORDS)["years"]
        self.assertEqual([(y["year"], y["total"]) for y in years], [("2025", 1), ("2026", 3)])

    def test_weekly_report(self):
        _, new, overdue = build_report(RECORDS, [("Microsoft", "Windows")], "2026-12-01", 7)
        self.assertEqual([r["cve_id"] for r in new], ["CVE-2"])
        self.assertEqual(len(overdue), 2)


@patch("app.fetch_catalog", return_value=RECORDS)
class WebTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        with app.app_context():
            db.drop_all()
            db.create_all()
        self.client = app.test_client()
        self.account = {"username": "tester", "password": "example-pass"}

    def log_in(self):
        self.client.post("/register", data=self.account)
        self.client.post("/login", data=self.account)

    def test_dashboard_requires_login(self, _):
        self.assertIn("/login", self.client.get("/dashboard").headers["Location"])

    def test_filter(self, _):
        self.log_in()
        page = self.client.get("/dashboard?vendor=forti").get_data(as_text=True)
        self.assertIn("CVE-4", page)
        self.assertNotIn("CVE-1", page)

    def test_watchlist_matches(self, _):
        self.log_in()
        page = self.client.post(
            "/dashboard", data={"vendor": "Microsoft", "product": "Windows"}
        ).get_data(as_text=True)
        self.assertIn("Watchlist matches", page)
        self.assertIn("Overdue", page)

    def test_feed_failure(self, fetch):
        self.log_in()
        fetch.return_value = None
        page = self.client.get("/dashboard").get_data(as_text=True)
        self.assertIn("CISA feed unavailable", page)


if __name__ == "__main__":
    unittest.main()
