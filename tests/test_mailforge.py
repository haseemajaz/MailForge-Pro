"""MailForge Pro unit tests (stdlib unittest, no network, no GUI).

Run: python -m unittest discover -s tests -v
The app module is loaded from path; its data-file constants are
patched to a temp directory so the real mailforge_data.json is
never touched.
"""
import importlib.util
import json
import os
import smtplib
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_app():
    spec = importlib.util.spec_from_file_location(
        "mailforge", os.path.join(ROOT, "mailforge-pro.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mf = load_app()


class TempStoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._old = (mf.DATA_FILE, mf.LEGACY_DATA_FILE)
        mf.DATA_FILE = os.path.join(self.tmp.name, "mailforge_data.json")
        mf.LEGACY_DATA_FILE = os.path.join(self.tmp.name, "atlas_data.json")

    def tearDown(self):
        mf.DATA_FILE, mf.LEGACY_DATA_FILE = self._old
        self.tmp.cleanup()


class TestLegacyMigration(TempStoreCase):
    def test_atlas_file_is_migrated(self):  # T1
        with open(mf.LEGACY_DATA_FILE, "w", encoding="utf-8") as f:
            json.dump({"servers": [{"id": "s1", "host": "smtp.gmail.com",
                                    "username": "a@gmail.com"}],
                       "lists": [], "templates": [], "campaigns": [],
                       "blacklist": [], "log": []}, f)
        store = mf.Store()
        self.assertEqual(len(store.data["servers"]), 1)
        self.assertTrue(os.path.exists(mf.DATA_FILE))
        self.assertTrue(os.path.exists(mf.LEGACY_DATA_FILE))  # kept
        self.assertIn("atlas_data.json", store.load_warning)


class TestSecurityWhitelist(unittest.TestCase):
    def test_unknown_security_refused_before_connect(self):  # T3
        for bad in ("TLS", "starttls ", "ssl2", "plain"):
            # "starttls " normalises to STARTTLS (valid); others refuse.
            srv = dict(host="127.0.0.1", port=1, username="u",
                       password="p", security=bad)
            if bad.strip().upper() == "STARTTLS":
                continue
            with self.assertRaises(ValueError):
                mf.smtp_connect(srv)

    def test_none_with_username_refused_without_confirmation(self):
        srv = dict(host="127.0.0.1", port=1, username="u",
                   password="p", security="None")
        with self.assertRaises(ValueError):
            mf.smtp_connect(srv)


class TestDailyCap(TempStoreCase):
    def test_zero_cap_is_blocked_not_unlimited(self):  # T8
        store = mf.Store()
        srv = dict(id="s1", host="h", username="u", daily_limit=0)
        self.assertEqual(store.remaining(srv), 0)

    def test_none_cap_is_uncapped(self):
        store = mf.Store()
        srv = dict(id="s1", host="h", username="u", daily_limit=None)
        self.assertIsNone(store.remaining(srv))

    def test_cap_counts_down(self):
        store = mf.Store()
        srv = dict(id="s1", host="h", username="u", daily_limit=2)
        store.record_sent(srv)
        self.assertEqual(store.remaining(srv), 1)
        store.record_sent(srv)
        self.assertEqual(store.remaining(srv), 0)


class TestCsvSafeCell(unittest.TestCase):
    def test_formula_cells_neutralised(self):  # T19
        for v in ("=1+1", "+cmd", "-2", "@SUM(A1)", "  =x"):
            self.assertTrue(mf.csv_safe_cell(v).startswith("'"), v)

    def test_normal_cells_unchanged(self):
        self.assertEqual(mf.csv_safe_cell("hello"), "hello")
        self.assertEqual(mf.csv_safe_cell(None), "")
        self.assertEqual(mf.csv_safe_cell(5), "5")


class TestPureHelpers(unittest.TestCase):
    def test_spin_picks_one(self):
        self.assertIn(mf.spin("{Hello|Hi} there"), ("Hello there", "Hi there"))

    def test_personalise_and_unknown(self):
        c = dict(name="Sara", email="sara@example.com")
        self.assertEqual(mf.personalise("Hi {name}", c), "Hi Sara")
        self.assertIn("{nmae}", mf.personalise("Hi {nmae}", c))
        self.assertEqual(mf.find_unknown_placeholders("Hi {nmae}", c), ["nmae"])

    def test_detect_provider_gmail(self):
        p = mf.detect_provider("smtp.gmail.com", "a@gmail.com")
        self.assertEqual(p["daily"], 500)

    def test_build_message_headers(self):
        srv = dict(username="me@example.com", from_email="me@example.com",
                   from_name="Me")
        msg = mf.build_message(srv, dict(email="you@example.com", name="You"),
                               dict(subject="Hi {name}", body="Body {name}",
                                    format="Plain text"))
        self.assertEqual(msg["Subject"], "Hi You")
        self.assertIn("mailto:me@example.com", msg["List-Unsubscribe"])


if __name__ == "__main__":
    unittest.main()
