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


class TestErrorClassification(unittest.TestCase):
    def test_disconnect_is_transient(self):  # T9
        err = smtplib.SMTPServerDisconnected("Connection unexpectedly closed")
        self.assertTrue(mf._is_transient_error(err))
        self.assertTrue(mf._is_disconnect_error(err))

    def test_5xx_permanent_4xx_transient(self):  # T10
        self.assertFalse(mf._is_transient_error(
            smtplib.SMTPResponseException(550, b"no such user")))
        self.assertTrue(mf._is_transient_error(
            smtplib.SMTPResponseException(451, b"try later")))

    def test_code_not_scraped_from_text(self):  # T10
        # A 550-looking fragment in unrelated text must not classify.
        err = ValueError("host mail550.example.com unreachable")
        self.assertIsNone(mf._smtp_code(err))
        self.assertNotIn("Mailbox not found", mf._friendly_error(err))

    def test_auth_error_friendly(self):
        err = smtplib.SMTPAuthenticationError(535, b"bad credentials")
        self.assertIn("App Password", mf._friendly_error(err))
        self.assertFalse(mf._is_transient_error(err))

    def test_retry_reconnects_after_disconnect(self):  # T9
        calls = {"n": 0}

        class FakeConn:
            def send_message(self, msg):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise smtplib.SMTPServerDisconnected("closed")
            def quit(self):
                pass
            def close(self):
                pass

        orig = mf.smtp_connect
        import types as _types
        orig_time = mf.time
        _clock = [1000.0]
        mf.time = _types.SimpleNamespace(
            time=lambda: _clock[0],
            sleep=lambda s: _clock.__setitem__(0, _clock[0] + s + 10))
        mf.smtp_connect = lambda server: FakeConn()
        try:
            ok, err, attempts = mf.send_with_retry(
                dict(id="s1", host="h", username="me@example.com",
                     from_email="me@example.com"),
                dict(email="you@example.com", name="You"),
                dict(subject="Hi", body="Body", format="Plain text"), {})
        finally:
            mf.smtp_connect = orig
            mf.time = orig_time
        self.assertTrue(ok)
        self.assertEqual(attempts, 2)


class TestCapacityPlan(unittest.TestCase):
    def test_days_uses_full_cap_not_remaining(self):  # T15
        days, _eta = mf.capacity_plan(600, remaining_today=10,
                                      full_daily_cap=500, delay=0)
        self.assertEqual(days, 3)  # 10 today + 500 + 90, not "60 days"

    def test_fits_today(self):
        days, eta = mf.capacity_plan(100, 500, 500, delay=5)
        self.assertEqual(days, 1)
        self.assertAlmostEqual(eta, 100 * 5 / 60.0)

    def test_rate_cap_and_batch_pause_in_eta(self):
        _days, eta = mf.capacity_plan(120, 1000, 1000, delay=0,
                                      per_minute_total=30,
                                      batch_size=50, batch_pause=60)
        # 120 msgs at 30/min = 4 min, + 2 batch pauses of 1 min
        self.assertAlmostEqual(eta, 6.0)

    def test_progress_key_distinguishes_list(self):  # T5
        self.assertNotEqual(mf.progress_key("C", "List A", "T"),
                            mf.progress_key("C", "List B", "T"))
