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
from datetime import date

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

    def test_send_phase_disconnect_is_not_retried(self):  # T9, v2.0 M2
        # T9 used to expect a reconnect after a disconnect from
        # send_message; v2.0 M2 deliberately changes that — the
        # server may already have accepted the message, so the
        # send is attempted exactly once and reported failed.
        # (A disconnect during connect still retries: see
        # TestBundleA20.test_m2_connect_phase_disconnect_still_retries.)
        calls = {"n": 0}

        class FakeConn:
            def send_message(self, msg):
                calls["n"] += 1
                raise smtplib.SMTPServerDisconnected("closed")
            def quit(self):
                pass
            def close(self):
                pass

        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        try:
            ok, err, attempts = mf.send_with_retry(
                dict(id="s1", host="h", username="me@example.com",
                     from_email="me@example.com"),
                dict(email="you@example.com", name="You"),
                dict(subject="Hi", body="Body", format="Plain text"), {})
        finally:
            mf.smtp_connect = orig
        self.assertFalse(ok)
        self.assertEqual(attempts, 1)
        self.assertEqual(calls["n"], 1)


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


class TestValidateData(unittest.TestCase):
    def test_rejects_non_dict_and_wrong_types(self):  # T12
        self.assertTrue(mf.validate_data([1, 2])[1])
        self.assertTrue(mf.validate_data({"servers": "x"})[1])
        self.assertTrue(mf.validate_data({"settings": [1]})[1])
        self.assertTrue(mf.validate_data(
            {"servers": [{"security": "TLS"}]})[1])

    def test_normalises_defaults_and_schema(self):
        data, err = mf.validate_data({"servers": []})
        self.assertEqual(err, "")
        self.assertEqual(data["schema_version"], mf.SCHEMA_VERSION)
        self.assertEqual(data["settings"]["theme"], "Light")
        self.assertIn("monthly_counts", data)


class TestParseContacts(unittest.TestCase):
    def test_headerless_first_contact_kept(self):  # T11
        contacts, skipped, _ = mf.parse_contacts(
            "a@example.com,Alice\nb@example.com,Bob\n")
        self.assertEqual([c["email"] for c in contacts],
                         ["a@example.com", "b@example.com"])
        self.assertEqual(contacts[0]["name"], "Alice")

    def test_headered_tab_and_duplicate_headers(self):
        contacts, _s, _n = mf.parse_contacts(
            "email\tname\tname\nx@example.com\tXavier\tX2\n")
        self.assertEqual(contacts[0]["name"], "Xavier")
        self.assertEqual(contacts[0]["name_2"], "X2")

    def test_dedupe_and_invalid(self):
        contacts, skipped, _ = mf.parse_contacts(
            "email,name\na@example.com,A\nA@example.com,Again\nnope,N\n")
        self.assertEqual(len(contacts), 1)
        self.assertEqual(skipped, 2)

    def test_cp1252_fallback_reported(self):
        contacts, _s, note = mf.parse_contacts(
            "email,name\na@example.com,Ren\xe9\n".encode("cp1252"))
        self.assertEqual(contacts[0]["name"], "Ren\xe9")
        self.assertIn("1252", note)


class TestPersonaliseV14(unittest.TestCase):
    def test_single_pass_no_double_substitution(self):  # T16
        c = dict(name="{company}", company="Acme")
        self.assertEqual(mf.personalise("Hi {name}", c), "Hi {company}")

    def test_unknown_in_spintax_branch_reported(self):
        c = dict(name="Sara")
        self.assertEqual(
            mf.find_unknown_placeholders("{Hi {nmae}|Hello} {name}", c),
            ["nmae"])

    def test_case_insensitive_placeholder(self):
        self.assertEqual(mf.personalise("Hi {Name}", dict(name="Sara")),
                         "Hi Sara")

    def test_html_escaping_and_text_part(self):  # T18
        srv = dict(username="me@example.com", from_email="me@example.com")
        msg = mf.build_message(
            srv, dict(email="you@example.com", name="<b>You</b>"),
            dict(subject="Hi", body="<p>Hello {name}</p>", format="HTML"))
        parts = list(msg.walk())
        html_part = [p for p in parts
                     if p.get_content_type() == "text/html"][0]
        text_part = [p for p in parts
                     if p.get_content_type() == "text/plain"][0]
        self.assertIn("&lt;b&gt;You&lt;/b&gt;", html_part.get_content())
        self.assertIn("Hello <b>You</b>", text_part.get_content())

    def test_header_newline_stripped_and_bad_from_rejected(self):  # T17
        srv = dict(username="me@example.com", from_email="me@example.com")
        msg = mf.build_message(
            srv, dict(email="you@example.com", name="You\nBcc: x@y.z"),
            dict(subject="Hi {name}", body="B", format="Plain text"))
        self.assertNotIn("\n", msg["Subject"])
        with self.assertRaises(ValueError):
            mf.build_message(dict(username="not-an-email"),
                             dict(email="you@example.com"),
                             dict(subject="s", body="b"))


class TestProviderAndMonthly(TempStoreCase):
    def test_host_primary_detection(self):  # T14
        p = mf.detect_provider("smtp.custom.example", "outlook@custom.example")
        self.assertEqual(p["name"], "Custom / Own server")
        p = mf.detect_provider("smtp.office365.com", "a@b.example")
        self.assertEqual(p["daily"], 10000)

    def test_ses_sandbox_rate_and_smtp2go_monthly(self):  # T23
        ses = [p for p in mf.PROVIDERS if "sandbox" in p["name"]][0]
        self.assertEqual(ses["per_minute"], 60)
        store = mf.Store()
        srv = dict(id="s1", host="mail.smtp2go.com", username="u",
                   provider="SMTP2GO (free)", daily_limit=200,
                   monthly_limit=2)
        store.record_sent(srv); store.record_sent(srv)
        self.assertEqual(store.remaining(srv), 0)  # monthly cap binds

    def test_counter_survives_host_edit(self):  # T7
        store = mf.Store()
        old = dict(id="s1", host="smtp.gmail.com", username="a@gmail.com",
                   daily_limit=500)
        store.record_sent(old)
        new = dict(old, host="smtp.googlemail.com")
        store.migrate_counter_key(old, new)
        self.assertEqual(store.sent_today(new), 1)
        self.assertEqual(store.remaining(new), 499)

    def test_save_roundtrip_and_lock(self):  # T13
        store = mf.Store()
        store.data["blacklist"] = ["x@example.com"]
        self.assertTrue(store.save())
        self.assertEqual(mf.Store().data["blacklist"], ["x@example.com"])
        lock_path = os.path.join(self.tmp.name, "instance.lock")
        first = mf.acquire_single_instance(lock_path)
        self.assertIsNotNone(first)
        self.assertIsNone(mf.acquire_single_instance(lock_path))
        first.close()


class TestValidateDeep(unittest.TestCase):
    def test_nested_junk_rejected(self):  # A1
        for bad in (
                {"lists": [{"name": "L", "contacts": [{"email": ["x"]}]}]},
                {"lists": [{"name": "L", "contacts": "nope"}]},
                {"daily_counts": {"2026-12-11": {"k": "many"}}},
                {"campaign_progress": {"k": {"sent_emails": [1]}}},
                {"servers": [{"host": "h", "port": 99999}]},
                {"servers": [{"host": "h", "daily_limit": -1}]},
                {"settings": {"delay_seconds": float("inf")}},
                {"templates": [{"name": "T", "body": {"x": 1}}]},
                {"log": [{"email": {"nested": 1}}]}):
            self.assertTrue(mf.validate_data(bad)[1], bad)

    def test_future_schema_refused_not_downgraded(self):  # A1
        data, err = mf.validate_data({"schema_version": 99})
        self.assertIsNone(data); self.assertIn("newer", err)

    def test_duplicate_names_and_ids_made_unique(self):
        data, err = mf.validate_data({"lists": [
            {"id": "x", "name": "News", "contacts": []},
            {"id": "x", "name": "news", "contacts": []}]})
        self.assertEqual(err, "")
        self.assertNotEqual(data["lists"][0]["id"], data["lists"][1]["id"])
        self.assertEqual(data["lists"][1]["name"], "news (2)")


class TestNumericAndMonthly(TempStoreCase):
    def test_numeric_typos_are_errors(self):
        for bad in ("50o", "1.5", "inf", "nan"):
            with self.assertRaises(ValueError):
                mf.parse_int_field(bad, "Daily limit", allow_blank=True)
        with self.assertRaises(ValueError):
            mf.parse_float_field("inf", "Delay")
        self.assertIsNone(mf.parse_int_field("", "X", allow_blank=True))

    def test_monthly_cap_binds_without_daily_cap(self):
        store = mf.Store()
        srv = dict(id="s1", host="h", username="u", daily_limit=None,
                   monthly_limit=1)
        self.assertEqual(store.remaining(srv), 1)
        store.record_sent(srv)
        self.assertEqual(store.remaining(srv), 0)

    def test_capacity_dedupes_duplicate_servers(self):
        store = mf.Store()
        a = dict(id="1", host="h", username="u", daily_limit=10)
        b = dict(id="2", host="H", username="U", daily_limit=10)
        self.assertEqual(len(mf.dedupe_servers(
            [a, b], store._counter_key)), 1)


class TestCircuitBreaker(TempStoreCase):
    def test_auth_is_server_level_and_not_retried(self):  # B2
        err = smtplib.SMTPAuthenticationError(535, b"bad")
        self.assertTrue(mf.is_server_level_error(err))
        self.assertTrue(mf.is_pre_send_error(err))
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: (_ for _ in ()).throw(err)
        try:
            ok, _e, attempts, exc, _refused = mf.send_with_retry_ex(
                dict(id="s", host="h", username="me@example.com",
                     from_email="me@example.com"),
                dict(email="you@example.com"),
                dict(subject="Hi", body="B", format="Plain text"), {})
        finally:
            mf.smtp_connect = orig
        self.assertFalse(ok); self.assertEqual(attempts, 1)

    def test_worker_fails_over_to_next_server(self):
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app.send_state = dict(running=True, paused=False, stop=False)
        app._pending_saves = 0; app._last_flush = 0
        app._progress_sets = {}; app._pending_suppress = []
        app.after = lambda ms, fn=None: fn() if fn else None
        app._say = lambda text: None
        app.refresh_all = lambda: None
        app._refresh_servers = lambda: None
        app._refresh_dashboard = lambda: None
        app._offer_auto_suppress = lambda: None
        app._maybe_auto_resume = lambda capped: None
        class P:
            def config(self, **kw): pass
        app.progress = P()
        sent = []
        class FakeConn:
            def send_message(self, msg): sent.append(msg["To"])
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        def connect(server):
            if server["id"] == "bad":
                raise smtplib.SMTPAuthenticationError(535, b"bad")
            return FakeConn()
        mf.smtp_connect = connect
        servers = [dict(id="bad", name="Bad", host="h1",
                        username="a@example.com",
                        from_email="a@example.com", daily_limit=10),
                   dict(id="good", name="Good", host="h2",
                        username="b@example.com",
                        from_email="b@example.com", daily_limit=10)]
        try:
            app._send_worker(
                dict(name="L", contacts=[dict(email="x@example.com"),
                                         dict(email="y@example.com")]),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"),
                0, servers, camp_name="k")
        finally:
            mf.smtp_connect = orig
        self.assertEqual(sent, ["x@example.com", "y@example.com"])
        statuses = [r["status"] for r in app.store.data["log"]]
        self.assertEqual(statuses.count("sent"), 2)

    def test_progress_marking_is_set_based(self):  # B1
        app = mf.App.__new__(mf.App)
        app.store = mf.Store(); app._progress_sets = {}
        for i in range(50):
            app._mark_progress_sent("k", f"u{i}@example.com")
            app._mark_progress_sent("k", f"u{i}@example.com")
        prog = app.store.data["campaign_progress"]["k"]
        self.assertEqual(len(prog["sent_emails"]), 50)



class TestSuppression(unittest.TestCase):
    def test_domain_and_address_entries(self):
        entries = {"bad@example.com", "@spam.example"}
        self.assertTrue(mf.is_suppressed("bad@example.com", entries))
        self.assertTrue(mf.is_suppressed("anyone@spam.example", entries))
        self.assertFalse(mf.is_suppressed("ok@example.com", entries))

    def test_import_export_metadata(self):
        rows = mf.parse_suppression_import(
            "entry,reason,source\na@example.com,unsubscribe,web\n"
            "example.org,hard bounce,import\nnot valid!!\n")
        # header row 'entry' is not a valid entry and is skipped
        self.assertEqual(rows[0], ("a@example.com", "unsubscribe", "web"))
        self.assertEqual(rows[1][0], "@example.org")
        data = mf.empty_data()
        added = mf.add_suppression(data, ["A@example.com", "@x.example"],
                                   reason="unsubscribe", source="test")
        self.assertEqual(added, 2)
        self.assertEqual(data["suppression"]["a@example.com"]["reason"],
                         "unsubscribe")
        self.assertEqual(mf.add_suppression(data, ["a@example.com"]), 0)


class TestPreflightAndWarmup(TempStoreCase):
    def test_preflight_blocks_and_warns_without_score(self):
        checks = mf.preflight_checks(
            dict(name="L"), dict(name="T", subject="HELLO WORLD!!!",
                                 body="Buy now", format="Plain text"),
            [dict(active=True)], [dict(email="a@example.com")],
            footer="")
        levels = [c[0] for c in checks]
        self.assertIn("warn", levels)
        self.assertFalse(any("score" in c[1].lower() and
                             any(ch.isdigit() for ch in c[1])
                             for c in checks))
        blocked = mf.preflight_checks(None, None, [], [])
        self.assertTrue(any(c[0] == "error" for c in blocked))

    def test_warmup_ramp_caps_remaining(self):
        import datetime as _dt
        srv = dict(id="s", host="h", username="u", daily_limit=500,
                   warmup_start_cap=50, warmup_daily_increase=50,
                   warmup_start="2026-12-01")
        self.assertEqual(mf.effective_daily_limit(
            srv, today=_dt.date(2026, 12, 1)), 50)
        self.assertEqual(mf.effective_daily_limit(
            srv, today=_dt.date(2026, 12, 11)), 500)  # capped by provider
        store = mf.Store()
        srv2 = dict(srv, warmup_start=_dt.date.today().isoformat())
        self.assertEqual(store.remaining(srv2), 50)

    def test_footer_appended_and_fallback_placeholder(self):
        srv = dict(username="me@example.com", from_email="me@example.com")
        msg = mf.build_message(
            srv, dict(email="you@example.com", name=""),
            dict(subject="Hi {name:friend}", body="Hello {name:friend}",
                 format="Plain text"),
            footer="Acme Ltd, 1 High Street")
        self.assertEqual(msg["Subject"], "Hi friend")
        self.assertIn("Acme Ltd", msg.get_content())



class TestSchemaV3AndAnalytics(TempStoreCase):
    def test_v2_data_migrates_old_log_rows_tolerated(self):
        v2 = {"schema_version": 2, "servers": [], "lists": [],
              "templates": [], "campaigns": [], "blacklist": [],
              "log": [{"time": "2026-12-01T10:00:00", "email": "a@b.co",
                       "status": "sent"}]}
        data, err = mf.validate_data(v2)
        self.assertEqual(err, "")
        self.assertEqual(data["schema_version"], 3)
        self.assertEqual(data["log"][0]["campaign"], "")
        self.assertIn("suppression", data)

    def test_analytics_attribution(self):
        log = [dict(status="sent", campaign="C1", template="T",
                    variant="A", server="S1"),
               dict(status="failed", campaign="C1", template="T",
                    variant="B", server="S1"),
               dict(status="sent", campaign="C1", template="T",
                    variant="B", server="S2")]
        stats = mf.log_analytics(log)
        self.assertEqual(stats["total"]["sent"], 2)
        self.assertEqual(stats["by_variant"]["B"]["failed"], 1)
        self.assertEqual(stats["by_campaign"]["C1"]["sent"], 2)

    def test_ab_variant_deterministic(self):
        self.assertEqual(mf.ab_variant("a@example.com", "k"),
                         mf.ab_variant("A@example.com", "k"))
        variants = {mf.ab_variant(f"u{i}@example.com", "k")
                    for i in range(100)}
        self.assertEqual(variants, {"A", "B"})

    def test_send_window(self):
        import datetime as _dt
        self.assertTrue(mf.in_send_window(
            "09:00", "17:00", now=_dt.datetime(2026, 1, 1, 10, 0)))
        self.assertFalse(mf.in_send_window(
            "09:00", "17:00", now=_dt.datetime(2026, 1, 1, 20, 0)))
        self.assertTrue(mf.in_send_window(
            "22:00", "06:00", now=_dt.datetime(2026, 1, 1, 23, 0)))
        self.assertTrue(mf.in_send_window("", ""))

    def test_attachment_copy_hash_and_mime(self):
        src = os.path.join(self.tmp.name, "notes.txt")
        with open(src, "w") as f:
            f.write("hello attachment")
        dest = mf.copy_attachment(
            src, dest_dir=os.path.join(self.tmp.name, "attachments"))
        self.assertTrue(os.path.exists(dest))
        self.assertEqual(os.path.basename(dest), "notes.txt")
        self.assertEqual(len(os.path.basename(
            os.path.dirname(dest))), 64)  # full sha256 folder
        srv = dict(username="me@example.com",
                   from_email="me@example.com")
        msg = mf.build_message(
            srv, dict(email="you@example.com"),
            dict(subject="Hi", body="B", format="Plain text"),
            attachments=[dest])
        parts = [p for p in msg.walk()
                 if p.get_content_disposition() == "attachment"]
        self.assertEqual(len(parts), 1)
        self.assertIn(b"hello attachment", parts[0].get_payload(decode=True))



class TestRetentionAndData(TempStoreCase):
    def test_prune_log_returns_removed_for_archive(self):
        import datetime as _dt
        data = mf.empty_data()
        data["log"] = [dict(time="2026-01-01T10:00:00", status="sent"),
                       dict(time="2026-12-10T10:00:00", status="sent")]
        removed = mf.prune_log(data, 30, today=_dt.date(2026, 12, 11))
        self.assertEqual(len(removed), 1)
        self.assertEqual(len(data["log"]), 1)
        self.assertEqual(mf.prune_log(data, 0), [])

    def test_prune_old_counts(self):
        import datetime as _dt
        data = mf.empty_data()
        data["daily_counts"] = {"2020-01-01": {"k": 1},
                                "2026-12-11": {"k": 2}}
        data["monthly_counts"] = {"2020-01": {"k": 1},
                                  "2026-12": {"k": 2}}
        mf.prune_old_counts(data, today=_dt.date(2026, 12, 11))
        self.assertEqual(list(data["daily_counts"]), ["2026-12-11"])
        self.assertEqual(list(data["monthly_counts"]), ["2026-12"])

    def test_rotate_backups_keeps_seven(self):
        src = os.path.join(self.tmp.name, "mailforge_data.json")
        with open(src, "w") as f:
            f.write("{}")
        bdir = os.path.join(self.tmp.name, "backups")
        os.makedirs(bdir)
        for i in range(9):
            with open(os.path.join(
                    bdir, f"mailforge-backup-2026-01-{i+1:02d}.json"),
                    "w") as f:
                json.dump({"schema_version": 3, "servers": [],
                           "lists": []}, f)
        mf.rotate_backups(src, keep=7, backup_dir=bdir)
        kept = [f for f in os.listdir(bdir)
                if f.startswith("mailforge-backup-")]
        self.assertEqual(len(kept), 7)

    def test_merge_and_segment(self):
        a = [dict(email="a@example.com", tags="vip"),
             dict(email="b@example.com", tags="beta", country="PK")]
        merged, added = mf.merge_contacts(
            a, [dict(email="A@example.com"), dict(email="c@example.com")])
        self.assertEqual((len(merged), added), (3, 1))
        self.assertEqual(len(mf.segment_contacts(a, tag="vip")), 1)
        self.assertEqual(len(mf.segment_contacts(a, country="pk")), 1)

    def test_v3_2_merge_counts_genuine_duplicates_only(self):
        # v3.2 L1: the merge report names the duplicate count,
        # and only genuine duplicates count — an incoming row
        # with an empty email is skipped by merge_contacts but
        # is not a duplicate.
        a = [dict(email="a@example.com"),
             dict(email="b@example.com")]
        incoming = [dict(email="A@example.com"),
                    dict(email=""),
                    dict(email="c@example.com")]
        merged, added = mf.merge_contacts(a, incoming)
        self.assertEqual((len(merged), added), (3, 1))
        self.assertEqual(mf.count_duplicate_contacts(a, incoming), 1)
        # No duplicates at all: zero, not the empty-email rows.
        self.assertEqual(mf.count_duplicate_contacts(
            a, [dict(email=""), dict(email="d@example.com")]), 0)



def make_worker_app(store=None):
    """App instance without Tk, wired for _send_worker tests."""
    app = mf.App.__new__(mf.App)
    app.store = store or mf.Store()
    app.send_state = dict(running=True, paused=False, stop=False)
    app._pending_saves = 0; app._last_flush = 0
    app._progress_sets = {}; app._pending_suppress = []
    app._aux_threads = []
    app.after = lambda ms, fn=None: fn() if fn else None
    app._say = lambda text: None
    app.refresh_all = lambda: None
    app._refresh_servers = lambda: None
    app._refresh_dashboard = lambda: None
    app._offer_auto_suppress = lambda: None
    app._maybe_auto_resume = lambda capped: None
    class P:
        def config(self, **kw): pass
    app.progress = P()
    return app


def srv_dict(sid, host="h", user=None, **kw):
    d = dict(id=sid, name=sid, host=host,
             username=user or f"{sid}@example.com",
             from_email=user or f"{sid}@example.com",
             daily_limit=100, active=True)
    d.update(kw)
    return d


class TestBundleA(TempStoreCase):
    def run_worker(self, app, contacts, servers, options=None):
        app._send_worker(
            dict(name="L", contacts=contacts),
            dict(name="T", subject="Hi", body="B", format="Plain text"),
            0, servers, camp_name="k", options=options or {})

    def test_h1_all_pre_send_fail_pauses_without_failing(self):
        app = make_worker_app()
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: (_ for _ in ()).throw(
            smtplib.SMTPAuthenticationError(535, b"bad"))
        servers = [srv_dict("a", "h1"), srv_dict("b", "h2")]
        try:
            self.run_worker(app, [dict(email="x@example.com"),
                                  dict(email="y@example.com")], servers)
        finally:
            mf.smtp_connect = orig
        statuses = [r["status"] for r in app.store.data["log"]]
        self.assertNotIn("failed", statuses)
        self.assertIn("paused-server-failing", statuses)
        prog = app.store.data["campaign_progress"].get("k", {})
        self.assertEqual(prog.get("failed_emails", []), [])
        # Breaker is 3 consecutive: one failure does NOT auto-disable.
        self.assertTrue(all(s["active"] for s in servers))

    def test_h2_stop_during_per_minute_wait_no_fabricated_failure(self):
        import threading as _th
        app = make_worker_app()
        sent = []
        class FakeConn:
            def send_message(self, msg): sent.append(msg["To"])
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        server = srv_dict("a", "h1", per_minute=1)  # 60s spacing
        _th.Timer(0.4, lambda: app.send_state.update(stop=True)).start()
        try:
            self.run_worker(app, [dict(email="x@example.com"),
                                  dict(email="y@example.com")], [server])
        finally:
            mf.smtp_connect = orig
        self.assertEqual(sent, ["x@example.com"])
        statuses = [r["status"] for r in app.store.data["log"]]
        self.assertNotIn("failed", statuses)
        prog = app.store.data["campaign_progress"].get("k", {})
        self.assertEqual(prog.get("failed_emails", []), [])
        self.assertEqual(prog.get("sent_emails"), ["x@example.com"])

    def test_m4_breaker_three_consecutive_and_health_recipient(self):
        app = make_worker_app()
        orig = mf.smtp_connect
        class FakeConn:
            def send_message(self, msg):
                raise smtplib.SMTPResponseException(421, b"try later")
            def quit(self): pass
            def close(self): pass
        mf.smtp_connect = lambda server: FakeConn()
        server = srv_dict("a", "h1")
        try:
            self.run_worker(app, [dict(email=f"u{i}@example.com")
                                  for i in range(3)], [server])
        finally:
            mf.smtp_connect = orig
        self.assertFalse(server["active"])  # after 3, not after 1
        self.assertTrue(server.get("auto_disabled"))
        self.assertEqual(len(server.get("health", [])), 3)
        # Recipient-level 550 also lands in health history.
        app2 = make_worker_app()
        class Fake550:
            def send_message(self, msg):
                raise smtplib.SMTPResponseException(550, b"no user")
            def quit(self): pass
            def close(self): pass
        mf.smtp_connect = lambda server: Fake550()
        server2 = srv_dict("b", "h2")
        try:
            self.run_worker(app2, [dict(email="x@example.com")], [server2])
        finally:
            mf.smtp_connect = orig
        self.assertEqual(len(server2.get("health", [])), 1)
        self.assertFalse(server2["health"][0]["ok"])
        self.assertTrue(server2["active"])  # recipient fault, no disable

    def test_m4_worker_dedupes_duplicate_servers(self):
        app = make_worker_app()
        calls = []
        orig = mf.smtp_connect
        def connect(server):
            calls.append(server["id"])
            raise smtplib.SMTPAuthenticationError(535, b"bad")
        mf.smtp_connect = connect
        dup_a = srv_dict("a", "smtp.example.com", "u@example.com")
        dup_b = srv_dict("b", "SMTP.example.com", "U@example.com")
        try:
            self.run_worker(app, [dict(email="x@example.com")],
                            [dup_a, dup_b])
        finally:
            mf.smtp_connect = orig
        self.assertEqual(calls, ["a"])  # twin never tried

    def test_m5_validate_v15_fields_and_warmup_capacity(self):
        for bad in (
                {"servers": [{"host": "h", "warmup_start_cap": "abc"}]},
                {"servers": [{"host": "h", "warmup_daily_increase": -1}]},
                {"servers": [{"host": "h", "warmup_start": "11/12/2026"}]},
                {"servers": [{"host": "h", "health": "great"}]},
                {"servers": [{"host": "h", "health": [{"ok": "yes"}]}]},
                {"servers": [{"host": "h", "auto_disabled": "yes"}]},
                {"settings": {"footer_text": 42}},
                {"settings": {"skip_blacklist": "yes"}},
                {"settings": {"domain_delay": "soon"}},
                {"settings": {"log_retention_days": 1.5}},
                {"suppression": {"a@b.co": {"reason": 3}}}):
            self.assertTrue(mf.validate_data(bad)[1], bad)
        # Junk warm-up direct call blocks (0), never crashes.
        self.assertEqual(mf.effective_daily_limit(
            dict(daily_limit=500, warmup_start_cap="abc")), 0)
        import datetime as _dt
        warm = dict(daily_limit=500, warmup_start_cap=50,
                    warmup_daily_increase=0,
                    warmup_start=_dt.date.today().isoformat())
        self.assertEqual(mf.full_daily_capacity([warm]), 50)

    def test_m8_suppression_always_honoured_and_junk_rejected(self):
        data = mf.empty_data()
        mf.add_suppression(data, ["gone@example.com", "@spam.example"],
                           reason="unsubscribe", source="web")
        data["blacklist"].append("legacy@example.com")  # no metadata
        meta = data["suppression"]
        # skip_blacklist=False: suppression STILL blocks.
        self.assertTrue(mf.is_blocked_recipient(
            "gone@example.com", data["blacklist"], meta, False))
        self.assertTrue(mf.is_blocked_recipient(
            "any@mail.spam.example", data["blacklist"], meta, False))
        # ...but legacy-only entries pass when skipping is off.
        self.assertFalse(mf.is_blocked_recipient(
            "legacy@example.com", data["blacklist"], meta, False))
        self.assertTrue(mf.is_blocked_recipient(
            "legacy@example.com", data["blacklist"], meta, True))
        for junk in ("@.com", "a@.com", "@-bad-.com", "@example",
                     "not an address", "@exam ple.com"):
            self.assertEqual(mf.normalise_suppression_entry(junk), "", junk)
        self.assertEqual(
            mf.normalise_suppression_entry("Example.COM"), "@example.com")
        # Subdomain matching is the documented decision.
        self.assertTrue(mf.is_suppressed("x@a.b.example.com",
                                         {"@example.com"}))
        self.assertFalse(mf.is_suppressed("x@notexample.com",
                                          {"@example.com"}))

    def test_m8_import_header_multiline_and_reason_update(self):
        rows = mf.parse_suppression_import(
            'entry,reason,source\n'
            'a@example.com,"unsubscribed,\nvia footer",web\n'
            'b@example.com,hard bounce,import\n')
        self.assertEqual(len(rows), 2)
        self.assertIn("via footer", rows[0][1])
        data = mf.empty_data()
        mf.add_suppression(data, ["a@example.com"], reason="old",
                           source="manual")
        added = mf.add_suppression(data, ["a@example.com"],
                                   reason="unsubscribe", source="web")
        self.assertEqual(added, 0)
        self.assertEqual(data["suppression"]["a@example.com"]["reason"],
                         "unsubscribe")
        self.assertEqual(data["suppression"]["a@example.com"]["source"],
                         "web")

    def test_m3_seed_addresses_deduped_and_validated(self):
        self.assertEqual(
            mf.parse_seed_addresses("a@example.com, A@example.com; "
                                    "b@example.com"),
            ["a@example.com", "b@example.com"])
        with self.assertRaises(ValueError):
            mf.parse_seed_addresses("a@example.com, nope")

    def test_h3_m1_invalid_numbers_keep_schedule_and_progress(self):
        app = make_worker_app()
        app.send_state = dict(running=False, paused=False, stop=False)
        app._schedule_notice = ""
        app.store.data["campaign_progress"]["k"] = dict(
            sent_emails=["x@example.com"], failed_emails=[],
            list="L", template="T")
        camp = dict(id="c1", name="C", list="L", template="T",
                    schedule_at="2026-12-12 09:00")
        app.store.data["campaigns"] = [camp]
        class Var:
            def __init__(self, v=""): self.v = v
            def get(self): return self.v
            def set(self, v): self.v = v
            def insert(self, i, v): self.v = v
            def delete(self, a, b): self.v = ""
        app.camp_name = Var("C"); app.camp_reply = Var("")
        app._campaign_inputs = lambda: (
            dict(name="L", contacts=[dict(email="x@example.com")]),
            dict(name="T", subject="Hi", body="B"), None)
        app.store.data["servers"] = [srv_dict("a", "h1")]
        def bad_numbers(quiet=False):
            app._last_input_error = "Delay must be a number."
            return None
        app._campaign_numbers = bad_numbers
        app._update_button_states = lambda: None
        ok = app._start_send(auto=True, scheduled_campaign=camp)
        self.assertFalse(ok)
        self.assertEqual(camp["schedule_at"], "2026-12-12 09:00")  # H3
        self.assertEqual(
            app.store.data["campaign_progress"]["k"]["sent_emails"],
            ["x@example.com"])  # M1: progress untouched
        self.assertIn("Delay", app._schedule_notice)  # surfaced, no modal



class TestBundleB(TempStoreCase):
    def test_m2_analytics_by_id_crosstab_date_seed_exclusion(self):
        log = [
            dict(time="2026-12-01T10:00:00", status="sent",
                 campaign="Old name", campaign_id="c1", variant="A",
                 template="T", server="S"),
            dict(time="2026-12-02T10:00:00", status="failed",
                 campaign="New name", campaign_id="c1", variant="B",
                 template="T", server="S"),
            dict(time="2026-12-02T11:00:00", status="sent",
                 campaign="(seed test)", campaign_id="seed-test",
                 variant="", template="T", server="S"),
            dict(time="2026-11-01T10:00:00", status="sent",
                 campaign="Old name", campaign_id="c1", variant="A",
                 template="T", server="S")]
        stats = mf.log_analytics(log, campaign_names={"c1": "New name"})
        self.assertEqual(list(stats["by_campaign"]), ["c1"])
        self.assertEqual(stats["by_campaign"]["c1"]["label"], "New name")
        self.assertEqual(stats["by_campaign"]["c1"]["sent"], 2)
        self.assertEqual(stats["total"]["sent"], 2)  # seed excluded
        self.assertEqual(
            stats["by_campaign_variant"]["c1|B"]["failed"], 1)
        ranged = mf.log_analytics(log, date_from="2026-12-01",
                                  date_to="2026-12-31")
        self.assertEqual(ranged["total"]["sent"], 1)
        with_seed = mf.log_analytics(log, include_seed_test=True)
        self.assertEqual(with_seed["total"]["sent"], 3)

    def test_m12_migration_remaps_references_by_id(self):
        data, err = mf.validate_data({
            "lists": [{"id": "l1", "name": "News", "contacts": []},
                      {"id": "l2", "name": "news", "contacts": []}],
            "templates": [{"id": "t1", "name": "Tpl", "subject": "s",
                           "body": "b"},
                          {"id": "t2", "name": "tpl", "subject": "s",
                           "body": "b"}],
            "campaigns": [{"id": "c1", "name": "C", "list": "news",
                           "template": "tpl", "list_id": "l2",
                           "template_id": "t2"}],
            "campaign_progress": {"c|news|tpl": dict(
                sent_emails=["x@example.com"], failed_emails=[],
                name="C", list="news", template="tpl",
                campaign_id="c1", list_id="l2", template_id="t2")}})
        self.assertEqual(err, "")
        self.assertEqual(data["lists"][1]["name"], "news (2)")
        self.assertEqual(data["campaigns"][0]["list"], "news (2)")
        self.assertEqual(data["campaigns"][0]["template"], "tpl (2)")
        keys = list(data["campaign_progress"])
        # v1.7 H3: progress with a stored campaign id is keyed by it.
        self.assertEqual(keys, ["id:c1"])

    def test_m10_archive_corrupt_dedupe_and_atomic_backup(self):
        adir = os.path.join(self.tmp.name, "backups")
        os.makedirs(adir)
        import datetime as _dt
        today = _dt.date(2026, 12, 12)
        archive = os.path.join(adir, "log-archive-2026-12-12.json")
        with open(archive, "w") as f:
            f.write("{corrupt")
        row = dict(time="2026-01-01T10:00:00", email="a@example.com",
                   server="S", status="sent", subject="Hi")
        mf.archive_pruned_log([row], adir, today=today)
        # Corrupt archive moved aside, not overwritten blindly.
        self.assertTrue(any(".corrupt-" in f
                            for f in os.listdir(adir)))
        mf.archive_pruned_log([row], adir, today=today)  # crash replay
        with open(archive) as f:
            self.assertEqual(len(json.load(f)), 1)  # no duplicate
        # Rotation never deletes a user's lookalike file.
        src = os.path.join(self.tmp.name, "mailforge_data.json")
        with open(src, "w") as f:
            json.dump({"schema_version": 3, "servers": [],
                       "lists": []}, f)
        user_file = os.path.join(adir, "mailforge-backup-2020-01-01.json")
        with open(user_file, "w") as f:
            f.write('{"my": "own file"}')
        for i in range(9):
            with open(os.path.join(
                    adir, f"mailforge-backup-2026-02-{i+1:02d}.json"),
                    "w") as f:
                json.dump({"schema_version": 3, "servers": [],
                           "lists": []}, f)
        mf.rotate_backups(src, keep=7, backup_dir=adir)
        self.assertTrue(os.path.exists(user_file))
        if os.name != "nt":
            dest = mf.atomic_copy(src, os.path.join(
                self.tmp.name, "copy.json"))
            self.assertEqual(os.stat(dest).st_mode & 0o777, 0o600)

    def test_m9_attachments_prepare_parse_orphans_workspace(self):
        src = os.path.join(self.tmp.name, "semi;colon.txt")
        with open(src, "w") as f:
            f.write("data")
        dest_dir = os.path.join(self.tmp.name, "attachments")
        stored = mf.prepare_attachments([src, src], dest_dir=dest_dir)
        self.assertEqual(len(stored), 1)  # deduped by content
        self.assertEqual(os.path.basename(stored[0]), "semi_colon.txt")
        field = mf.format_attachment_field(["/tmp/a;b.txt", "/tmp/c.txt"])
        self.assertEqual(mf.parse_attachment_field(field),
                         ["/tmp/a;b.txt", "/tmp/c.txt"])
        data = mf.empty_data()
        data["campaigns"] = [dict(name="C", attachments=stored)]
        orphan_src = os.path.join(self.tmp.name, "orphan.txt")
        with open(orphan_src, "w") as f:
            f.write("orphan")
        orphan = mf.copy_attachment(orphan_src, dest_dir=dest_dir)
        orphans = mf.find_orphan_attachments(data, dest_dir)
        self.assertEqual(orphans, [orphan])
        self.assertEqual(
            mf.delete_orphan_attachments(orphans, dest_dir), (1, 0, []))
        self.assertFalse(os.path.exists(orphan))
        # Workspace zip round-trip incl. attachments.
        zip_path = os.path.join(self.tmp.name, "ws.zip")
        self.assertEqual(mf.export_workspace(data, zip_path,
                                             attachments_dir=dest_dir), 1)
        dest_base = os.path.join(self.tmp.name, "restored")
        loaded, count = mf.import_workspace(zip_path, dest_base=dest_base)
        self.assertEqual(count, 1)
        self.assertEqual(loaded["campaigns"][0]["name"], "C")
        rel = os.path.relpath(stored[0], self.tmp.name)
        self.assertTrue(os.path.exists(os.path.join(dest_base, rel)))
        # Traversal refused.
        import zipfile as _zf
        bad = os.path.join(self.tmp.name, "bad.zip")
        with _zf.ZipFile(bad, "w") as zf:
            zf.writestr("mailforge_data.json", "{}")
            zf.writestr("../evil.txt", "x")
        with self.assertRaises(ValueError):
            mf.import_workspace(bad, dest_base=dest_base)

    def test_v3_orphan_delete_reports_failures(self):
        # v3.0 L1: delete_orphan_attachments returns
        # (deleted, failed); a path outside attachments/ is
        # skipped and counted, and a file os.remove cannot
        # delete is counted, not swallowed.
        dest_dir = os.path.join(self.tmp.name, "attachments")
        os.makedirs(dest_dir, exist_ok=True)
        good = os.path.join(dest_dir, "good.txt")
        with open(good, "w") as f:
            f.write("good")
        outside = os.path.join(self.tmp.name, "outside.txt")
        with open(outside, "w") as f:
            f.write("outside")
        # A directory where a file is expected: os.remove
        # raises IsADirectoryError (an OSError) even as root,
        # where a read-only directory would not stop a delete.
        stuck_dir = os.path.join(dest_dir, "stuck")
        os.makedirs(stuck_dir, exist_ok=True)
        deleted, failed, failed_paths = mf.delete_orphan_attachments(
            [good, outside, stuck_dir], dest_dir)
        self.assertEqual((deleted, failed), (1, 2))
        self.assertEqual(failed_paths, [outside, stuck_dir])
        self.assertFalse(os.path.exists(good))
        self.assertTrue(os.path.exists(outside))
        self.assertTrue(os.path.isdir(stuck_dir))
        # All-deleted path still reports zero failures.
        again = os.path.join(dest_dir, "again.txt")
        with open(again, "w") as f:
            f.write("again")
        self.assertEqual(
            mf.delete_orphan_attachments([again], dest_dir), (1, 0, []))

    def test_v3_1_orphan_delete_names_failed_paths(self):
        # v3.1 L1: the failed paths are returned alongside the
        # counts, and format_failed_orphan_names names them —
        # basenames when unique, folder + basename when two
        # orphans share a filename, capped with "+N more".
        dest_dir = os.path.join(self.tmp.name, "attachments")
        os.makedirs(dest_dir, exist_ok=True)
        good = os.path.join(dest_dir, "good.txt")
        with open(good, "w") as f:
            f.write("good")
        outside = os.path.join(self.tmp.name, "outside.txt")
        with open(outside, "w") as f:
            f.write("outside")
        stuck_dir = os.path.join(dest_dir, "stuck")
        os.makedirs(stuck_dir, exist_ok=True)
        deleted, failed, failed_paths = mf.delete_orphan_attachments(
            [good, outside, stuck_dir], dest_dir)
        self.assertEqual((deleted, failed), (1, 2))
        self.assertEqual(failed_paths, [outside, stuck_dir])
        self.assertEqual(
            mf.format_failed_orphan_names(failed_paths),
            "outside.txt, stuck")
        # Duplicate basenames are disambiguated by folder.
        self.assertEqual(
            mf.format_failed_orphan_names([
                os.path.join(dest_dir, "sub1", "dup.txt"),
                os.path.join(dest_dir, "sub2", "dup.txt")]),
            "sub1/dup.txt, sub2/dup.txt")
        # Long lists are capped, with the remainder counted.
        many = [os.path.join(dest_dir, f"f{i}.txt") for i in range(7)]
        self.assertEqual(
            mf.format_failed_orphan_names(many),
            "f0.txt, f1.txt, f2.txt, f3.txt, f4.txt, +2 more")

    def test_m11_template_import_caps_and_types(self):
        ok = mf.parse_template_import(json.dumps(
            [{"name": "T", "subject": "Hi", "body": "B",
              "format": "HTML", "reply_to": "r@example.com"}]),
            filename="t.json")
        self.assertEqual(ok[0]["format"], "HTML")
        for bad in (json.dumps([{"name": "T", "body": 123}]),
                    json.dumps([{"name": "T", "format": "PDF"}]),
                    json.dumps([{"name": "T"}] * 101),
                    json.dumps([{"name": "T", "body": "x" * 500001}]),
                    json.dumps(["not-a-dict"])):
            with self.assertRaises(ValueError):
                mf.parse_template_import(bad, filename="t.json")
        with self.assertRaises(ValueError):
            mf.parse_template_import("x" * (2 * 1024 * 1024 + 1),
                                     filename="t.txt")



class TestBundleC(TempStoreCase):
    def test_dns_checklist_records_no_lookup(self):
        text = mf.dns_checklist("example.com", "Google Workspace",
                                "smtp.gmail.com")
        self.assertIn("v=spf1 include:_spf.google.com -all", text)
        self.assertIn("_dmarc.example.com", text)
        self.assertIn("v=DMARC1; p=none; rua=mailto:dmarc@example.com",
                      text)
        self.assertIn("_domainkey.example.com", text)
        self.assertIn("does not look up DNS", text)

    def test_preflight_m7_completion(self):
        contacts = [dict(email="a@example.com", name="A",
                         consent_source="web", consent_date="2026-01-01"),
                    dict(email="b@example.com",
                         consent_source="", consent_date="bad-date")]
        checks = mf.preflight_checks(
            dict(name="L"),
            dict(name="T", subject="Hi {name} {nmae}",
                 body="Hello {company:friend} {city}",
                 format="Plain text"),
            [dict(active=True, name="S", host="smtp.other.example",
                  username="u@other.example",
                  from_email="me@example.com",
                  provider="Custom / Own server")],
            contacts, footer="Acme",
            subject_b="HELLO WORLD THIS IS SUBJECT B!!!",
            reply_to="not-an-email",
            cc=["cc@example.com"], remaining_total=2)
        text = "\n".join(t for _l, t in checks)
        self.assertIn("{nmae} for 2 contact(s)", text)
        self.assertIn("{city} for 2 contact(s)", text)
        self.assertIn("Fallback will fire", text)
        self.assertIn("Subject B is mostly CAPITAL", text)
        self.assertIn("Reply-To", text)
        self.assertTrue(any(l == "error" and "Reply-To" in t
                            for l, t in checks))
        self.assertIn("From domain @example.com differs", text)
        self.assertIn("consent source/date", text)
        self.assertIn("consent date(s) are not", text)
        self.assertIn("Footer looks short", text)
        self.assertIn("no visible unsubscribe", text)
        # CC makes recipients 4 > remaining 2: capacity warning.
        self.assertIn("less than 4 recipients", text)

    def test_preflight_encoded_attachment_and_duplicates(self):
        path = os.path.join(self.tmp.name, "big.bin")
        with open(path, "wb") as f:
            f.write(b"x" * (4 * 1024 * 1024))
        checks = mf.preflight_checks(
            dict(name="L"), dict(name="T", subject="Hi", body="B",
                                 format="Plain text"),
            [dict(active=True, name="S", host="h",
                  username="me@example.com",
                  from_email="me@example.com")],
            [dict(email="a@example.com", consent_source="web",
                  consent_date="2026-01-01")],
            footer="Acme Ltd, 1 High Street. Unsubscribe anytime.",
            attachments=[path, path])
        text = "\n".join(t for _l, t in checks)
        self.assertIn("Duplicate attachment", text)
        self.assertIn("encode to ~5 MB", text)  # 4MB * 1.37

    def test_eta_honesty_m6(self):
        _d, eta_plain = mf.capacity_plan(100, 1000, 1000, delay=0)
        _d, eta_domain = mf.capacity_plan(
            100, 1000, 1000, delay=0, domain_delay=30,
            max_domain_share=1.0)
        self.assertAlmostEqual(eta_domain, 50.0)
        _d, eta_attach = mf.capacity_plan(
            100, 1000, 1000, delay=0,
            attachment_bytes=10 * 1024 * 1024)
        self.assertGreater(eta_attach, eta_plain + 20)
        days, _eta = mf.capacity_plan(100, 1000, 1000, delay=60,
                                      window_minutes=30)
        self.assertGreaterEqual(days, 4)  # 100min in 30min windows
        # CC/BCC recipients count against caps.
        days, _eta = mf.capacity_plan(100, 150, 100, delay=0,
                                      recipients_per_message=2)
        self.assertEqual(days, 2)

    def test_cc_bcc_headers_and_cap_counting(self):
        srv = dict(username="me@example.com",
                   from_email="me@example.com")
        msg = mf.build_message(
            srv, dict(email="you@example.com"),
            dict(subject="Hi", body="B", format="Plain text"),
            cc=["cc@example.com"], bcc=["bcc@example.com"])
        self.assertEqual(msg["Cc"], "cc@example.com")
        self.assertEqual(msg["Bcc"], "bcc@example.com")
        self.assertEqual(mf.parse_address_list(
            "a@example.com, A@example.com; b@example.com"),
            ["a@example.com", "b@example.com"])
        store = mf.Store()
        server = dict(id="s", host="h", username="u", daily_limit=10)
        store.record_sent(server, count=3)
        self.assertEqual(store.remaining(server), 7)

    def test_dry_run_summary_and_consent_parse(self):
        summary = mf.dry_run_summary(
            [dict(email="a@example.com"), dict(email="b@example.com")],
            1, 1, dict(cc=["cc@example.com"], ab_enabled=True,
                       subject_b="B", campaign_id="c1"),
            remaining_total=10)
        self.assertIn("DRY RUN", summary)
        self.assertIn("Recipients counting CC/BCC: 4", summary)
        self.assertIn("A/B split", summary)
        contacts, _skipped, _note = mf.parse_contacts(
            "email,name,consent_source,consent_date\n"
            "a@example.com,A,web form,2026-01-01\n")
        self.assertEqual(contacts[0]["consent_source"], "web form")
        self.assertEqual(contacts[0]["consent_date"], "2026-01-01")

    def test_worker_cc_counts_toward_cap(self):
        app = make_worker_app()
        sent = []
        class FakeConn:
            def send_message(self, msg): sent.append(msg)
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        server = srv_dict("a", "h1", daily_limit=10)
        try:
            app._send_worker(
                dict(name="L", contacts=[dict(email="x@example.com")]),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"),
                0, [server], camp_name="k",
                options=dict(cc=["cc@example.com"],
                             bcc=["bcc@example.com"]))
        finally:
            mf.smtp_connect = orig
        self.assertEqual(sent[0]["Cc"], "cc@example.com")
        self.assertEqual(app.store.sent_today(server), 3)


class TestBundleA17(TempStoreCase):
    """v1.7 A: partial refusal (H1), whole-message cap fit (H2),
    progress keyed by campaign id (H3), phase classification (M1),
    validation before mutation (M2)."""

    def run_worker(self, app, contacts, servers, options=None):
        app._send_worker(
            dict(name="L", contacts=contacts),
            dict(name="T", subject="Hi", body="B", format="Plain text"),
            0, servers, camp_name="k", options=options or {})

    def test_h1_to_refused_is_failed_not_sent_and_suppressed(self):
        app = make_worker_app()
        class FakeConn:
            def send_message(self, msg):
                return {"x@example.com": (550, b"no such user")}
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        server = srv_dict("a", "h1")
        try:
            self.run_worker(app, [dict(email="x@example.com")],
                            [server], options=dict(auto_suppress=True))
        finally:
            mf.smtp_connect = orig
        statuses = [r["status"] for r in app.store.data["log"]]
        self.assertEqual(statuses, ["failed"])
        self.assertEqual(app.store.sent_today(server), 0)
        self.assertIn("x@example.com",
                      app.store.data["campaign_progress"]["k"]["failed_emails"])
        self.assertIn("x@example.com", app._pending_suppress)

    def test_h1_cc_refused_counts_only_accepted(self):
        app = make_worker_app()
        class FakeConn:
            def send_message(self, msg):
                return {"cc@example.com": (550, b"no such user")}
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        server = srv_dict("a", "h1")
        try:
            self.run_worker(app, [dict(email="x@example.com")],
                            [server], options=dict(
                                cc=["cc@example.com"],
                                bcc=["bcc@example.com"]))
        finally:
            mf.smtp_connect = orig
        row = app.store.data["log"][0]
        self.assertEqual(row["status"], "sent")
        self.assertIn("cc@example.com", row["error"])
        self.assertEqual(app.store.sent_today(server), 2)  # To + BCC

    def test_h2_message_needing_more_than_remaining_pauses(self):
        app = make_worker_app()
        sent = []
        class FakeConn:
            def send_message(self, msg): sent.append(msg)
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        server = srv_dict("a", "h1", daily_limit=2)
        try:
            self.run_worker(app, [dict(email="x@example.com")],
                            [server], options=dict(
                                cc=["cc@example.com"],
                                bcc=["bcc@example.com"]))
        finally:
            mf.smtp_connect = orig
        self.assertEqual(sent, [])  # 3 recipients, only 2 left
        self.assertIn("paused-all-capped",
                      [r["status"] for r in app.store.data["log"]])

    def test_m1_connect_timeout_auto_pauses_not_failed(self):
        app = make_worker_app()
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: (_ for _ in ()).throw(
            TimeoutError("timed out"))
        servers = [srv_dict("a", "h1"), srv_dict("b", "h2")]
        try:
            self.run_worker(app, [dict(email="x@example.com")], servers)
        finally:
            mf.smtp_connect = orig
        statuses = [r["status"] for r in app.store.data["log"]]
        self.assertIn("paused-server-failing", statuses)
        self.assertNotIn("failed", statuses)

    def test_m1_local_build_error_aborts_without_failing(self):
        app = make_worker_app()
        orig = mf.smtp_connect
        class FakeConn:
            def quit(self): pass
            def close(self): pass
        mf.smtp_connect = lambda server: FakeConn()
        # No From address and no username: build_message raises.
        server = dict(id="a", name="a", host="h", username="",
                      from_email="", daily_limit=100, active=True)
        try:
            self.run_worker(app, [dict(email="x@example.com"),
                                  dict(email="y@example.com")], [server])
        finally:
            mf.smtp_connect = orig
        statuses = [r["status"] for r in app.store.data["log"]]
        self.assertIn("paused-local-error", statuses)
        self.assertNotIn("failed", statuses)

    def test_h3_progress_rekeyed_by_campaign_id(self):
        data, err = mf.validate_data({
            "campaigns": [{"id": "c1", "name": "C", "list": "L",
                           "template": "T"}],
            "campaign_progress": {"c|l|t": dict(
                sent_emails=["x@example.com"], failed_emails=[],
                name="C", list="L", template="T", campaign_id="c1")}})
        self.assertEqual(err, "")
        self.assertEqual(list(data["campaign_progress"]), ["id:c1"])
        self.assertEqual(
            data["campaign_progress"]["id:c1"]["sent_emails"],
            ["x@example.com"])
        self.assertEqual(mf.progress_key_for("c1", "Renamed", "L", "T"),
                         "id:c1")
        self.assertEqual(mf.progress_key_for("", "C", "L", "T"),
                         mf.progress_key("C", "L", "T"))

    def test_m2_attachment_failure_keeps_progress(self):
        app = make_worker_app()
        app.send_state = dict(running=False, paused=False, stop=False)
        app._schedule_notice = ""
        app.store.data["campaign_progress"]["id:c1"] = dict(
            sent_emails=["x@example.com"], failed_emails=[],
            list="L", template="T", campaign_id="c1")
        app.store.data["campaigns"] = [dict(
            id="c1", name="C", list="L", template="T")]
        class Var:
            def __init__(self, v=""): self.v = v
            def get(self): return self.v
            def set(self, v): self.v = v
            def insert(self, i, v): self.v = v
            def delete(self, a, b): self.v = ""
        app.camp_name = Var("C"); app.camp_reply = Var("")
        app._campaign_inputs = lambda: (
            dict(name="L", contacts=[dict(email="x@example.com")]),
            dict(name="T", subject="Hi", body="B"), 0)
        app.store.data["servers"] = [srv_dict("a", "h1")]
        app._campaign_numbers = lambda quiet=False: (0, 0, 0.0)
        app._campaign_options = lambda quiet=False: dict(
            footer="", domain_delay=0, cc=[], bcc=[], dry_run=False,
            auto_suppress=False, subject_b="", ab_enabled=False,
            attachments=[os.path.join(self.tmp.name, "missing.bin")],
            schedule_at="", window_start="", window_end="",
            auto_resume=False)
        app._preflight = lambda quiet=False: []
        app._update_button_states = lambda: None
        ok = app._start_send(auto=True)
        self.assertFalse(ok)
        prog = app.store.data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["sent_emails"], ["x@example.com"])


class TestBundleB17(TempStoreCase):
    """v1.7 B: portable workspace (M3), suppression normalisation
    (M5), contact export/edit completeness (M12)."""

    def test_workspace_export_relative_and_manifest_validated(self):
        src = os.path.join(self.tmp.name, "a.txt")
        with open(src, "w") as f:
            f.write("data")
        dest_dir = os.path.join(self.tmp.name, "attachments")
        stored = mf.prepare_attachments([src], dest_dir=dest_dir)[0]
        data = mf.empty_data()
        data["campaigns"] = [dict(name="C", attachments=[stored])]
        zip_path = os.path.join(self.tmp.name, "ws.zip")
        self.assertEqual(mf.export_workspace(data, zip_path,
                                             attachments_dir=dest_dir), 1)
        import zipfile as _zf
        with _zf.ZipFile(zip_path) as zf:
            exported = json.loads(zf.read("mailforge_data.json"))
            manifest = json.loads(zf.read("workspace-manifest.json"))
        # Stored relative, not the exporter's absolute path (M3).
        self.assertEqual(
            exported["campaigns"][0]["attachments"],
            [mf.relative_attachment_path(stored, self.tmp.name)])
        self.assertEqual(manifest["app"], mf.APP_NAME)
        self.assertEqual(manifest["schema_version"], mf.SCHEMA_VERSION)
        # Import into a DIFFERENT folder: attachments land there.
        dest_base = os.path.join(self.tmp.name, "elsewhere")
        loaded, count = mf.import_workspace(zip_path, dest_base=dest_base)
        self.assertEqual(count, 1)
        rel = exported["campaigns"][0]["attachments"][0]
        self.assertTrue(os.path.exists(os.path.join(dest_base, rel)))
        self.assertEqual(loaded["campaigns"][0]["attachments"], [rel])
        # Wrong-app manifest refused.
        bad = os.path.join(self.tmp.name, "bad.zip")
        with _zf.ZipFile(bad, "w") as zf:
            zf.writestr("mailforge_data.json", "{}")
            zf.writestr("workspace-manifest.json",
                        json.dumps({"app": "Something Else"}))
        with self.assertRaises(ValueError):
            mf.import_workspace(bad, dest_base=dest_base)

    def test_workspace_import_stages_before_touching_live(self):
        # A workspace whose data is invalid must not touch the
        # live attachments folder (M3 atomicity).
        dest_base = os.path.join(self.tmp.name, "live")
        live_att = os.path.join(dest_base, "attachments")
        os.makedirs(live_att)
        keep = os.path.join(live_att, "keep.txt")
        with open(keep, "w") as f:
            f.write("keep")
        import zipfile as _zf
        bad = os.path.join(self.tmp.name, "bad.zip")
        with _zf.ZipFile(bad, "w") as zf:
            zf.writestr("mailforge_data.json",
                        json.dumps({"servers": "not-a-list"}))
            zf.writestr("attachments/new.txt", "new")
        with self.assertRaises(ValueError):
            mf.import_workspace(bad, dest_base=dest_base)
        self.assertTrue(os.path.exists(keep))
        self.assertFalse(os.path.exists(
            os.path.join(live_att, "new.txt")))

    def test_suppression_normalised_on_load_and_suffix_warned(self):
        data, err = mf.validate_data({
            "blacklist": ["A@EXAMPLE.COM", "junk!!", "@co.uk",
                          "user@example.com"],
            "suppression": {"X@Example.com": {"reason": "unsub"},
                            "bad entry": {"reason": "x"}}})
        self.assertEqual(err, "")
        self.assertEqual(data["blacklist"],
                         ["@co.uk", "a@example.com",
                          "user@example.com"])
        self.assertIn("x@example.com", data["suppression"])
        self.assertNotIn("bad entry", data["suppression"])
        self.assertTrue(mf.is_public_suffix_entry("@co.uk"))
        self.assertFalse(mf.is_public_suffix_entry("@example.com"))
        self.assertEqual(mf.public_suffix_warnings(
            ["@co.uk", "@example.com"]), ["@co.uk"])

    def test_contact_export_fields_and_edit_validation(self):
        contacts = [dict(email="a@example.com", name="A",
                         custom_note="hi", consent_source="web"),
                    dict(email="b@example.com", extra_flag="x")]
        fields = mf.list_export_fields(contacts)
        self.assertIn("custom_note", fields)
        self.assertIn("extra_flag", fields)
        self.assertEqual(fields[:3], ["email", "name", "company"])
        self.assertEqual(
            mf.validate_contact_edit("bad", [], ""), 
            "That does not look like a valid email address.")
        self.assertEqual(
            mf.validate_contact_edit("b@example.com",
                                     ["b@example.com"], ""),
            "That email is already in this list.")
        self.assertEqual(
            mf.validate_contact_edit("c@example.com", [],
                                     "12 Jan 2026"),
            "Consent date must be YYYY-MM-DD (or blank).")
        self.assertEqual(
            mf.validate_contact_edit("c@example.com", [], "2026-01-12"),
            "")
        # Spaced duplicate headers collapse (M12).
        parsed, _s, _n = mf.parse_contacts(
            "email,first name\na@example.com,Ann\n")
        self.assertEqual(parsed[0]["first_name"], "Ann")
        self.assertNotIn("first name", parsed[0])

    def test_validate_data_rejects_bad_template_schedule_cc(self):
        base = {"templates": [{"name": "T", "format": "PDF"}]}
        _d, err = mf.validate_data(base)
        self.assertIn("format", err)
        base = {"campaigns": [{"name": "C", "schedule_at": "tomorrow"}]}
        _d, err = mf.validate_data(base)
        self.assertIn("schedule_at", err)
        base = {"campaigns": [{"name": "C", "cc": "not-an-email"}]}
        _d, err = mf.validate_data(base)
        self.assertIn("CC", err)


class TestBundleC17(TempStoreCase):
    """v1.7 C: dry-run simulation (M8), DNS accuracy + alignment
    (M7), effective capacity (M9), analytics recipients/dates (M11)."""

    def test_domain_aligns_label_boundary(self):
        self.assertTrue(mf.domain_aligns("mail.example.com",
                                         "example.com"))
        self.assertTrue(mf.domain_aligns("example.com", "example.com"))
        self.assertFalse(mf.domain_aligns("notexample.com",
                                          "example.com"))
        self.assertFalse(mf.domain_aligns("example.com.evil.com",
                                          "example.com"))
        srv = dict(name="S", host="notexample.com", provider="",
                   username="a@other.com", from_email="a@example.com",
                   active=True)
        checks = mf.preflight_checks(
            dict(name="L"), dict(subject="Hi", body="x"),
            [srv], [dict(email="a@example.com")])
        self.assertTrue(any("verify SPF/DKIM" in t for _l, t in checks))

    def test_dns_checklist_provider_accurate(self):
        ses = mf.dns_checklist("example.com",
                               "Amazon SES (production)", "")
        self.assertNotIn("include:amazonses.com", ses)
        self.assertIn("MAIL FROM", ses)
        sg = mf.dns_checklist("example.com", "SendGrid", "")
        self.assertNotIn("include:sendgrid.net", sg)
        self.assertIn("CNAME", sg)
        mg = mf.dns_checklist("example.com", "Mailgun", "")
        self.assertNotIn("include:mailgun.org", mg)
        gw = mf.dns_checklist("example.com", "Google Workspace", "")
        self.assertIn("include:_spf.google.com", gw)
        self.assertIn("Create dmarc@example.com first", gw)
        # Per-server checklist covers each From domain (M7).
        text = mf.dns_checklist_for_servers([
            dict(name="A", provider="Google Workspace", host="",
                 from_email="a@one.example", active=True),
            dict(name="B", provider="SendGrid", host="",
                 from_email="b@two.example", active=True),
            dict(name="Off", provider="Gmail (free)", host="",
                 from_email="c@three.example", active=False)])
        self.assertIn("one.example", text)
        self.assertIn("two.example", text)
        self.assertNotIn("three.example", text)

    def test_simulate_campaign_resume_cap_window_attachments(self):
        store = mf.Store.__new__(mf.Store)
        store.data = mf.empty_data()
        srv = dict(name="S", host="smtp.example.com", port=587,
                   username="a@example.com", from_email="a@example.com",
                   provider="Gmail (free)", daily_limit=2,
                   active=True, id="s1")
        store.data["servers"] = [srv]
        store._today_cache = {}
        sendable = [dict(email="a@example.com"),
                    dict(email="b@example.com"),
                    dict(email="c@example.com")]
        options = dict(cc=["cc@example.com"], delay=0)
        sim = mf.simulate_campaign(
            store, sendable, options, [srv],
            already_sent=["a@example.com"],
            window_start="00:00", window_end="23:59")
        # Resume skips a@; per-message 2 recipients, cap 2 left ->
        # only one of b@/c@ fits whole-message (H2).
        self.assertEqual(sim["already_sent"], 1)
        self.assertEqual(sim["pending"], 2)
        self.assertEqual(sim["per_message"], 2)
        self.assertEqual(sim["would_send"], 1)
        self.assertEqual(sim["would_pause"], 1)
        self.assertTrue(sim["in_window"])
        # Outside the window nothing would send now.
        sim2 = mf.simulate_campaign(
            store, sendable, options, [srv],
            window_start="00:00", window_end="00:01",
            now=mf.datetime(2026, 12, 12, 12, 0))
        self.assertFalse(sim2["in_window"])
        # Missing attachment reported.
        sim3 = mf.simulate_campaign(
            store, sendable, dict(options, attachments=["/no/such/file.pdf"]),
            [srv])
        self.assertEqual(sim3["missing_attachments"],
                         ["/no/such/file.pdf"])
        summary = mf.dry_run_summary(
            sendable, 0, 0, options, simulation=sim)
        self.assertIn("Already sent (resume skips them): 1", summary)
        self.assertIn("would auto-pause at the cap: 1", summary)

    def test_effective_capacity_summary(self):
        store = mf.Store.__new__(mf.Store)
        store.data = mf.empty_data()
        store._today_cache = {}
        warm = dict(name="W", host="h", username="u", provider="",
                    daily_limit=100, warmup_start_cap=10,
                    warmup_daily_increase=5,
                    warmup_start="2026-12-10", active=True, id="w")
        off = dict(name="Off", host="h2", username="u2", provider="",
                   daily_limit=50, active=False, id="o")
        uncapped = dict(name="U", host="h3", username="u3", provider="",
                        daily_limit=None, active=True, id="u")
        # v1.8 H1: the summary takes an explicit `today` instead of
        # assuming the test runs on 2026-12-12 (date time-bomb).
        cap, left, excluded = mf.effective_capacity_summary(
            [warm, off, uncapped], store, today=date(2026, 12, 12))
        # Warm-up on 2026-12-12: 10 + 2*5 = 20 effective, not 100.
        self.assertEqual(cap, 20)
        self.assertEqual(left, 20)
        self.assertIn("Off (disabled)", excluded)
        self.assertIn("U (no fixed cap)", excluded)
        # Same start, two days later the ramp has grown by 10.
        cap2, left2, _ex = mf.effective_capacity_summary(
            [warm, off, uncapped], store, today=date(2026, 12, 14))
        self.assertEqual(cap2, 30)
        self.assertEqual(left2, 30)

    def test_analytics_recipients_and_date_validation(self):
        log = [
            dict(time="2026-12-01T10:00:00", status="sent",
                 campaign="C", campaign_id="c1", template="T",
                 variant="A", server="S", recipient_count=3),
            dict(time="2026-12-01T10:01:00", status="failed",
                 campaign="C", campaign_id="c1", template="T",
                 variant="A", server="S"),
            dict(time="2026-12-02T10:00:00", status="paused-cap",
                 campaign="C", campaign_id="c1", template="T",
                 variant="A", server="S"),
        ]
        stats = mf.log_analytics(log)
        # Sent counts recipients (3), not messages (1).
        self.assertEqual(stats["total"]["sent"], 3)
        self.assertEqual(stats["total"]["failed"], 1)
        self.assertEqual(stats["total"]["other"], 1)
        ranged = mf.log_analytics(log, date_from="2026-12-02")
        self.assertEqual(ranged["total"]["sent"], 0)
        self.assertEqual(ranged["total"]["other"], 1)
        with self.assertRaises(ValueError):
            mf.log_analytics(log, date_from="Dec 2026")
        with self.assertRaises(ValueError):
            mf.log_analytics(log, date_to="2026-13-01")


class TestBundleD17(TempStoreCase):
    """v1.7 D: deterministic packaging (M10), rename remapping."""

    def test_package_release_deterministic_and_checked(self):
        import importlib.util as _ilu
        import subprocess
        root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        script = os.path.join(root, "tools", "package_release.py")
        spec = _ilu.spec_from_file_location("pkg", script)
        pkg = _ilu.module_from_spec(spec)
        spec.loader.exec_module(pkg)
        out1 = os.path.join(self.tmp.name, "one")
        out2 = os.path.join(self.tmp.name, "two")
        zip1, sha1 = pkg.build_zip(out_dir=out1)
        zip2, sha2 = pkg.build_zip(out_dir=out2)
        self.assertEqual(sha1, sha2, "packaging is not reproducible")
        self.assertEqual(os.path.basename(zip1),
                         f"MailForge-Pro-v{mf.APP_VERSION}.zip")
        self.assertEqual(pkg.check_zip(zip1), sha1)
        import zipfile as _zf
        with _zf.ZipFile(zip1) as zf:
            names = zf.namelist()
        folder = f"MailForge-Pro-v{'.'.join(mf.APP_VERSION.split('.')[:2])}"
        self.assertTrue(all(n.startswith(folder + "/") for n in names))
        self.assertIn(f"{folder}/mailforge-pro.py", names)
        self.assertIn(f"{folder}/WINDOWS-ACCEPTANCE.md", names)
        self.assertNotIn(f"{folder}/mailforge_data.json", names)
        # A tampered zip fails --check.
        bad = os.path.join(self.tmp.name, "bad.zip")
        with _zf.ZipFile(bad, "w") as zf:
            zf.writestr(f"{folder}/mailforge-pro.py", "tampered")
        with self.assertRaises(SystemExit):
            pkg.check_zip(bad)
        # CLI end-to-end (also exercises SHA256SUMS.txt).
        # sys.executable, not "python3": the Windows runners have
        # no python3 binary (v1.7 CI: all 4 Windows legs failed
        # on this line while Ubuntu/macOS passed).
        import sys as _sys
        res = subprocess.run(
            [_sys.executable, script, "--out-dir", out1],
            capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(sha1, res.stdout)
        with open(os.path.join(out1, "SHA256SUMS.txt")) as f:
            self.assertIn(sha1, f.read())

    def _rename_worker_app(self):
        app = make_worker_app()
        app.send_state["running"] = False  # guard must allow the rename
        app.store.data["lists"] = [dict(
            id="l1", name="Old List", contacts=[])]
        app.store.data["templates"] = [dict(
            id="t1", name="Old Template", subject="Hi", body="x",
            format="Plain text")]
        app.store.data["campaigns"] = [dict(
            id="c1", name="Camp", list_id="l1", list="Old List",
            template_id="t1", template="Old Template")]
        app.store.data["campaign_progress"] = {
            "id:c1": dict(name="Camp", list="Old List",
                          template="Old Template", sent_emails=[],
                          failed_emails=[])}
        return app

    def test_rename_list_remaps_campaign_and_progress(self):
        app = self._rename_worker_app()
        class Var:
            def __init__(self, v): self._v = v
            def get(self): return self._v
            def set(self, v): self._v = v
        app.list_var = Var("Old List")
        app._current_list = lambda: app.store.data["lists"][0]
        orig_ask = mf.simpledialog.askstring
        mf.simpledialog.askstring = lambda *a, **k: "New List"
        try:
            app._rename_list()
        finally:
            mf.simpledialog.askstring = orig_ask
        self.assertEqual(app.store.data["lists"][0]["name"], "New List")
        self.assertEqual(
            app.store.data["campaigns"][0]["list"], "New List")
        self.assertEqual(
            app.store.data["campaign_progress"]["id:c1"]["list"],
            "New List")

    def test_rename_template_remaps_campaign_and_progress(self):
        app = self._rename_worker_app()
        app._selected_template = lambda: app.store.data["templates"][0]
        orig_ask = mf.simpledialog.askstring
        mf.simpledialog.askstring = lambda *a, **k: "New Template"
        try:
            app._rename_template()
        finally:
            mf.simpledialog.askstring = orig_ask
        self.assertEqual(
            app.store.data["templates"][0]["name"], "New Template")
        self.assertEqual(
            app.store.data["campaigns"][0]["template"], "New Template")
        self.assertEqual(
            app.store.data["campaign_progress"]["id:c1"]["template"],
            "New Template")


class TestBundleA18(TempStoreCase):
    """v1.8 Bundle A: date-injected capacity (H1), stale progress
    cache after a store swap (H2)."""

    def test_reset_store_clears_progress_cache(self):  # H2
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app._progress_sets = {}
        app._schedule_declined = {("c1", "2026-12-14 10:00")}
        app._schedule_retry_after = {("c1", "2026-12-14 10:00"): 9999999999}
        # v1.9 H1: every piece of store-keyed App state, not just
        # the progress cache — an armed auto-resume left behind
        # after a restore/import can auto-send the wrong campaign.
        app._auto_resume_campaign = "X"
        app._auto_resume_retry_after = 9999999999
        app._pending_suppress = ["bounce@example.com"]
        app._loaded_campaign_id = "c9"
        app._mark_progress_sent("camp1", "a@example.com")
        self.assertIn(("camp1", "sent_emails"), app._progress_sets)
        app._reset_store()
        self.assertEqual(app._progress_sets, {})
        self.assertEqual(app._schedule_declined, set())
        self.assertEqual(app._schedule_retry_after, {})
        self.assertEqual(app._auto_resume_campaign, "")
        self.assertEqual(app._auto_resume_retry_after, 0)
        self.assertEqual(app._pending_suppress, [])
        self.assertEqual(app._loaded_campaign_id, "")
        # A re-mark after the reset appends again (no stale skip).
        app._mark_progress_sent("camp1", "a@example.com")
        prog = app.store.data["campaign_progress"]["camp1"]
        self.assertEqual(prog["sent_emails"], ["a@example.com"])


class TestBundleA19(TempStoreCase):
    """v1.9 Bundle A: _reset_store() must clear ALL store-keyed
    App state (H1), and an auto-resume for a campaign that no
    longer exists in the store must never start a send."""

    def _bare_app(self, campaigns, pending):
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app.store.data["servers"] = [dict(
            id="s1", name="S", host="smtp.example.com", port=587,
            username="a@example.com", from_email="a@example.com",
            provider="Gmail (free)", daily_limit=500, active=True)]
        app.store.data["campaigns"] = campaigns
        app.send_state = dict(running=False, paused=False, stop=False)
        app._aux_running = lambda: False
        app.after = lambda ms, fn=None: None
        app._auto_resume_campaign = pending
        app._auto_resume_retry_after = 0
        # Set explicitly: getattr() on a bare App.__new__ (no tk
        # root) recurses through tkinter's __getattr__ for missing
        # attributes, and _schedule_check swallows that silently.
        app._form_snapshot = None
        app._schedule_notice = ""
        app._schedule_declined = set()
        app._schedule_retry_after = {}

        class _Var:
            def __init__(self, value=""):
                self._v = value
            def get(self):
                return self._v
            def set(self, value):
                self._v = value
        app.camp_saved = _Var()
        app._loaded = []
        app._started = []
        app._load_campaign = lambda: app._loaded.append(
            app.camp_saved.get())
        app._start_send = lambda auto=False, **kw: app._started.append(
            app.camp_saved.get()) or True
        return app

    def test_auto_resume_missing_campaign_clears_pending_never_sends(self):
        # Campaign X capped out, then a restore/import swapped in a
        # store that does not contain X: the stale resume must be
        # cleared, not fall through to sending the loaded form.
        app = self._bare_app([], "X")
        app._schedule_check()
        self.assertEqual(app._auto_resume_campaign, "")
        self.assertEqual(app._loaded, [])
        self.assertEqual(app._started, [])
        self.assertIn("X", app._schedule_notice)

    def test_auto_resume_existing_campaign_still_resumes(self):
        app = self._bare_app(
            [dict(id="c1", name="X", schedule_at="")], "X")
        app._schedule_check()
        self.assertEqual(app._loaded, ["X"])
        self.assertEqual(app._started, ["X"])
        self.assertEqual(app._auto_resume_campaign, "")


class TestBundleB19(TempStoreCase):
    """v1.9 Bundle B: preflight must dedupe CC/BCC like the worker
    and the simulator (M1); the dry-run report must say its
    per-server split is first-fit (M2)."""

    def _ses_server(self):
        return dict(id="s1", name="SES", host="smtp.example.com",
                    port=587, username="a@example.com",
                    from_email="a@example.com",
                    provider="Amazon SES (sandbox)", daily_limit=200,
                    active=True)

    def _tpl(self):
        return dict(name="T", subject="Hi", body="Hello",
                    format="Plain text")

    def test_preflight_dedupes_cc_bcc_at_provider_limit(self):  # M1
        # To a@, CC = a@ + 49 others: the real message has exactly
        # 50 recipients (the SES per-message limit), but the old
        # 1 + len(CC) count read 51 and blocked the send.
        cc = ["a@example.com"] + [f"c{i}@example.com"
                                  for i in range(49)]
        checks = mf.preflight_checks(
            dict(name="L"), self._tpl(), [self._ses_server()],
            [dict(email="a@example.com")], cc=cc, bcc=[])
        self.assertFalse(
            any(c[0] == "error" for c in checks),
            f"deduped 50-recipient message blocked: {checks}")
        ok = [t for level, t in checks if level == "ok"]
        self.assertTrue(any("50 recipients" in t for t in ok), ok)

    def test_preflight_dedupes_cc_against_bcc(self):  # M1
        checks = mf.preflight_checks(
            dict(name="L"), self._tpl(), [self._ses_server()],
            [dict(email="a@example.com")],
            cc=["a@example.com", "b@example.com"],
            bcc=["b@example.com", "c@example.com"])
        # To a@ + CC/BCC {a@, b@, c@} = 3 recipients, not 5.
        ok = [t for level, t in checks if level == "ok"]
        self.assertTrue(any("3 recipients" in t for t in ok), ok)

    def test_dry_run_report_states_first_fit_split(self):  # M2
        store = mf.Store.__new__(mf.Store)
        store.data = mf.empty_data()
        srv = dict(name="S", host="smtp.example.com", port=587,
                   username="a@example.com", from_email="a@example.com",
                   provider="Gmail (free)", daily_limit=500,
                   active=True, id="s1")
        store.data["servers"] = [srv]
        store._today_cache = {}
        sim = mf.simulate_campaign(
            store, [dict(email="a@example.com")],
            dict(delay=0), [srv])
        summary = mf.dry_run_summary(
            [dict(email="a@example.com")], 0, 0, {}, simulation=sim)
        self.assertIn("first-fit", summary.lower())


class TestBundleC19(TempStoreCase):
    """v1.9 Bundle C: theme failures are logged, not swallowed
    (M3); a manual dry-run returns False (no worker started) —
    the latter is covered in tests/gui_smoke.py, where a real
    window exists."""

    def test_theme_failure_is_logged_not_swallowed(self):  # M3
        app = mf.App.__new__(mf.App)
        with self.assertLogs("mailforge", level="WARNING") as cm:
            app._log_theme_error("apply", RuntimeError("boom"))
        self.assertTrue(any("Theme apply failed" in m
                            for m in cm.output), cm.output)


class TestBundleB18(TempStoreCase):
    """v1.8 Bundle B: dry-run recipient dedup (M1), refused CC/BCC
    auto-suppress (M2), recipient-count cap fallbacks (M5)."""

    def _sim_store(self):
        store = mf.Store.__new__(mf.Store)
        store.data = mf.empty_data()
        store._today_cache = {}
        srv = dict(name="S", host="smtp.example.com", port=587,
                   username="a@example.com", from_email="a@example.com",
                   provider="Gmail (free)", daily_limit=1,
                   active=True, id="s1")
        store.data["servers"] = [srv]
        return store, srv

    def test_simulate_dedupes_cc_against_to(self):  # M1
        store, srv = self._sim_store()
        # CC yourself: the worker sends 1 recipient for a@'s message
        # (To == CC), 2 for b@'s. Cap 1 fits a@ only.
        sendable = [dict(email="a@example.com"),
                    dict(email="b@example.com")]
        sim = mf.simulate_campaign(
            store, sendable, dict(cc=["A@example.com"], delay=0), [srv])
        self.assertEqual(sim["recipients"], 3)
        self.assertEqual(sim["would_send"], 1)
        self.assertEqual(sim["would_pause"], 1)
        # Everyone CC'd is the To as well: 1 recipient per message.
        sim2 = mf.simulate_campaign(
            store, [dict(email="a@example.com")],
            dict(cc=["a@example.com"], delay=0), [srv])
        self.assertEqual(sim2["per_message"], 1)
        self.assertEqual(sim2["recipients"], 1)
        self.assertEqual(sim2["would_send"], 1)

    def test_refused_cc_hard_bounce_is_auto_suppressed(self):  # M2
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app.send_state = dict(running=True, paused=False, stop=False)
        app._pending_saves = 0; app._last_flush = 0
        app._progress_sets = {}; app._pending_suppress = []
        app.after = lambda ms, fn=None: fn() if fn else None
        app._say = lambda text: None
        app.refresh_all = lambda: None
        app._refresh_servers = lambda: None
        app._refresh_dashboard = lambda: None
        app._offer_auto_suppress = lambda: None
        app._maybe_auto_resume = lambda capped: None
        class P:
            def config(self, **kw): pass
        app.progress = P()
        class FakeConn:
            def send_message(self, msg):
                return {"cc@example.com": (550, b"no such user")}
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        srv = dict(id="s1", name="S", host="h",
                   username="a@example.com", from_email="a@example.com",
                   daily_limit=10, active=True)
        try:
            app._send_worker(
                dict(name="L", contacts=[dict(email="to@example.com")]),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"),
                0, [srv], camp_name="k",
                options=dict(auto_suppress=True,
                             cc=["cc@example.com"]))
        finally:
            mf.smtp_connect = orig
        self.assertEqual(
            [r["status"] for r in app.store.data["log"]], ["sent"])
        self.assertEqual(
            app.store.data["log"][0]["recipient_count"], 1)
        self.assertIn("cc@example.com", app._pending_suppress)
        self.assertNotIn("to@example.com", app._pending_suppress)

    def test_cap_fallbacks_count_recipients(self):  # M5
        store = mf.Store()
        today = date.today().isoformat()
        srv = dict(id="s1", host="h", username="u",
                   from_email="u@h", provider="", daily_limit=100,
                   active=True, name="S")
        store.data["log"] = [
            dict(time=today + "T10:00:00", status="sent",
                 server_id="s1", recipient_count=3),
            dict(time=today + "T10:01:00", status="sent",
                 server_id="s1"),  # legacy row: counts 1
            dict(time=today + "T10:02:00", status="failed",
                 server_id="s1", recipient_count=9),
            dict(time="2020-01-01T10:00:00", status="sent",
                 server_id="s1", recipient_count=50),
        ]
        self.assertEqual(store.sent_today(srv), 4)
        self.assertEqual(store.sent_this_month(srv), 4)


class TestBundleC18(TempStoreCase):
    """v1.8 Bundle C: auto-resume dirty-form deferral (M3),
    safety-copy pruning (M6)."""

    def test_auto_resume_defers_while_form_dirty(self):  # M3
        import time
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app.store.data["servers"] = [dict(
            id="s1", name="S", host="h", username="u",
            from_email="u@h", provider="", daily_limit=10, active=True)]
        # v1.9 H1: the pending campaign must exist in the store —
        # a missing campaign is dropped by the existence check,
        # so this deferral scenario needs a real campaign present.
        app.store.data["campaigns"] = [dict(
            id="c1", name="Camp", schedule_at="")]
        app.send_state = dict(running=False, paused=False, stop=False)
        app._aux_running = lambda: False
        app.after = lambda ms, fn=None: None
        notices = []
        app._set_schedule_notice = lambda text: notices.append(text)
        loads = []
        app._load_campaign = lambda: loads.append(1)
        starts = []
        app._start_send = lambda auto=False, **kw: starts.append(1) or True
        class Var:
            def set(self, v): pass
        app.camp_saved = Var()
        app._auto_resume_campaign = "Camp"
        app._auto_resume_retry_after = 0
        # Dirty form: auto-resume must defer, not clobber edits.
        app._form_dirty = lambda: True
        app._schedule_check()
        self.assertEqual(loads, [])
        self.assertEqual(starts, [])
        self.assertEqual(app._auto_resume_campaign, "Camp")
        self.assertGreater(app._auto_resume_retry_after, time.time())
        self.assertTrue(notices and "defer" in notices[-1].lower())
        # Clean form: it proceeds and clears the pending resume.
        # (The 5-minute deferral from the dirty case is reset first,
        # as it would be after the retry interval elapses.)
        app._auto_resume_retry_after = 0
        app._form_dirty = lambda: False
        app._schedule_check()
        self.assertEqual(loads, [1])
        self.assertEqual(starts, [1])
        self.assertEqual(app._auto_resume_campaign, "")

    def test_safety_copies_pruned_to_newest_three(self):  # M6
        base = self.tmp.name
        for i in range(5):
            p = os.path.join(
                base, f"mailforge_data.json.before-restore-2026010{i}-000000")
            with open(p, "w", encoding="utf-8") as f:
                f.write("x")
            os.utime(p, (1000 + i, 1000 + i))
            d = os.path.join(
                base, f"attachments.before-import-2026010{i}-000000")
            os.makedirs(d)
            os.utime(d, (1000 + i, 1000 + i))
        with open(os.path.join(base, "mailforge_data.json"),
                  "w", encoding="utf-8") as f:
            f.write("keep me")
        pruned = mf.prune_safety_copies(base, keep=3)
        self.assertEqual(pruned, 4)  # 2 old data + 2 old attachment copies
        remaining = sorted(os.listdir(base))
        self.assertIn("mailforge_data.json", remaining)
        for i in (2, 3, 4):
            self.assertIn(
                f"mailforge_data.json.before-restore-2026010{i}-000000",
                remaining)
            self.assertIn(
                f"attachments.before-import-2026010{i}-000000", remaining)
        for i in (0, 1):
            self.assertNotIn(
                f"mailforge_data.json.before-restore-2026010{i}-000000",
                remaining)


class TestBundleA20(TempStoreCase):
    """v2.0 Bundle A: name-collision identity (M1), phase-tagged
    retry (M2). Tests first — these fail on v1.9.0."""

    def _var(self, value=""):
        class Var:
            def __init__(self, v=""): self.v = v
            def get(self): return self.v
            def set(self, v): self.v = v
            def insert(self, i, v): self.v = v
            def delete(self, a, b): self.v = ""
        return Var(value)

    def _save_app(self, camp_name, campaigns, loaded_id=""):
        app = make_worker_app()
        app.send_state = dict(running=False, paused=False, stop=False)
        app._loaded_campaign_id = loaded_id
        app.store.data["campaigns"] = campaigns
        app.camp_name = self._var(camp_name)
        app.camp_reply = self._var("")
        app.camp_attachments = self._var("")
        app._campaign_inputs = lambda: (
            dict(name="L", id="l1",
                 contacts=[dict(email="x@example.com")]),
            dict(name="T", id="t1", subject="Hi", body="B"), 0)
        app._campaign_numbers = lambda: (0, 50, 0.0)
        app._campaign_options = lambda: dict(
            attachments=[], cc_text="", bcc_text="")
        return app

    def test_m1_fresh_save_under_existing_name_creates_copy(self):
        app = self._save_app("C", [dict(
            id="c1", name="C", list="L", template="T",
            list_id="l1", template_id="t1", delay=0)])
        orig_info = mf.messagebox.showinfo
        mf.messagebox.showinfo = lambda *a, **k: None
        try:
            app._save_campaign()
        finally:
            mf.messagebox.showinfo = orig_info
        camps = app.store.data["campaigns"]
        self.assertEqual(len(camps), 2)
        orig = next(c for c in camps if c["id"] == "c1")
        self.assertEqual(orig["list"], "L")  # untouched
        self.assertEqual(orig["template"], "T")
        new = next(c for c in camps if c["id"] != "c1")
        self.assertEqual(new["name"], "C (2)")
        self.assertEqual(app._loaded_campaign_id, new["id"])

    def test_m1_loaded_save_still_updates_in_place(self):
        app = self._save_app("C2", [dict(
            id="c1", name="C", list="L", template="T",
            list_id="l1", template_id="t1", delay=0)],
            loaded_id="c1")
        orig_info = mf.messagebox.showinfo
        mf.messagebox.showinfo = lambda *a, **k: None
        try:
            app._save_campaign()
        finally:
            mf.messagebox.showinfo = orig_info
        camps = app.store.data["campaigns"]
        self.assertEqual(len(camps), 1)
        self.assertEqual(camps[0]["id"], "c1")
        self.assertEqual(camps[0]["name"], "C2")

    def test_m1_fresh_send_under_existing_name_skips_nobody(self):
        app = make_worker_app()
        app.send_state = dict(running=False, paused=False, stop=False)
        app._loaded_campaign_id = ""  # fresh form, nothing loaded
        app.store.data["campaigns"] = [dict(
            id="c1", name="C", list="L", template="T")]
        # The other campaign already mailed x@ — a fresh send
        # under the same name must NOT inherit that skip.
        app.store.data["campaign_progress"]["id:c1"] = dict(
            sent_emails=["x@example.com"], failed_emails=[],
            list="L", template="T", campaign_id="c1")
        app.camp_name = self._var("C")
        app.camp_reply = self._var("")
        contacts = [dict(email="x@example.com"),
                    dict(email="y@example.com")]
        app._campaign_inputs = lambda: (
            dict(name="L", id="l1", contacts=contacts),
            dict(name="T", id="t1", subject="Hi", body="B"), 0)
        app._campaign_numbers = lambda quiet=False: (0, 50, 0.0)
        app._campaign_options = lambda quiet=False: dict(
            footer="", domain_delay=0, cc=[], bcc=[], dry_run=False,
            auto_suppress=False, subject_b="", ab_enabled=False,
            attachments=[], schedule_at="", window_start="",
            window_end="", auto_resume=False)
        app._preflight = lambda quiet=False: []
        app._update_button_states = lambda: None
        app.store.data["servers"] = [srv_dict("a", "h1")]
        sent = []
        class FakeConn:
            def send_message(self, msg):
                sent.append(msg["To"]); return {}
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        try:
            self.assertTrue(app._start_send(auto=True))
            app.send_thread.join(timeout=10)
        finally:
            mf.smtp_connect = orig
        self.assertFalse(app.send_thread.is_alive())
        self.assertEqual(sorted(sent),
                         ["x@example.com", "y@example.com"])
        # The other campaign's progress is untouched.
        self.assertEqual(
            app.store.data["campaign_progress"]["id:c1"]["sent_emails"],
            ["x@example.com"])

    def test_m2_send_phase_disconnect_is_never_retried(self):
        sent = []
        class FakeConn:
            def send_message(self, msg):
                sent.append(msg)
                raise smtplib.SMTPServerDisconnected(
                    "Connection unexpectedly closed")
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        try:
            ok, err, attempts, exc, refused = mf.send_with_retry_ex(
                srv_dict("a", "h1"), dict(email="x@example.com"),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"), {})
        finally:
            mf.smtp_connect = orig
        self.assertEqual(len(sent), 1)  # accepted-or-not: no re-send
        self.assertFalse(ok)
        self.assertEqual(attempts, 1)
        self.assertIsInstance(exc, mf.SendPhaseDisconnectError)

    def test_m2_connect_phase_disconnect_still_retries(self):
        calls = []
        def flaky(server):
            calls.append(1)
            raise smtplib.SMTPServerDisconnected(
                "dropped during connect")
        orig = mf.smtp_connect
        mf.smtp_connect = flaky
        try:
            ok, err, attempts, exc, refused = mf.send_with_retry_ex(
                srv_dict("a", "h1"), dict(email="x@example.com"),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"), {}, max_attempts=2)
        finally:
            mf.smtp_connect = orig
        self.assertFalse(ok)
        self.assertEqual(attempts, 2)
        self.assertEqual(len(calls), 2)


class TestBundleC20(TempStoreCase):
    """v2.0 Bundle C: bounded per-widget theme logging (L1).
    Test first — fails on v1.9.0 (bare except: pass)."""

    def test_l1_per_widget_theme_failure_logged_once_per_class(self):
        app = mf.App.__new__(mf.App)
        app._palette = dict(field="#fff", fg="#000", selected="#ccc",
                            selected_fg="#000", border="#888",
                            accent="#00f", zebra="#eee")
        class BrokenText:
            def configure(self, **kw):
                raise RuntimeError("no such option")
        class BrokenTree:
            def tag_configure(self, *a, **k):
                raise RuntimeError("bad tag")
        with self.assertLogs("mailforge", level="WARNING") as cm:
            app._apply_theme_to_text(BrokenText())
            app._apply_theme_to_text(BrokenText())  # same class: silent
            app._apply_theme_to_tree(BrokenTree())
            app._apply_theme_to_tree(BrokenTree())  # same class: silent
        text_lines = [m for m in cm.output if "Theme text:" in m]
        tree_lines = [m for m in cm.output if "Theme tree:" in m]
        self.assertEqual(len(text_lines), 1, cm.output)
        self.assertEqual(len(tree_lines), 1, cm.output)


class TestBundleB20(TempStoreCase):
    """v2.0 Bundle B: _today_cache invalidation (L3), schedule
    check logging (L4), dry-run legacy dedup (L2). Tests first —
    L2 and L4 fail on v1.9.0; L3 pins behaviour that already
    holds (migrate_counter_key clears the cache)."""

    def test_l3_counter_migration_invalidates_today_cache(self):
        store = mf.Store()
        a = dict(id="a", host="h1", username="u")
        b = dict(id="b", host="h2", username="u")
        store.record_sent(a)
        store.record_sent(a)
        self.assertEqual(store.sent_today(a), 2)  # fills the cache
        store.migrate_counter_key(a, b)
        self.assertEqual(store.sent_today(a), 0)  # bucket moved away
        self.assertEqual(store.sent_today(b), 2)
        store.migrate_counter_key(b, a)  # A -> B -> A in one day
        self.assertEqual(store.sent_today(a), 2)
        self.assertEqual(store.sent_today(b), 0)

    def test_l4_schedule_check_logs_exceptions(self):
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app.store.data["campaigns"] = [dict(
            id="c1", name="Camp", schedule_at="2000-01-01 00:00")]
        app.send_state = dict(running=False, paused=False, stop=False)
        app._aux_running = lambda: False
        app.after = lambda ms, fn=None: None  # no re-arm recursion
        app._schedule_declined = set()
        app._schedule_retry_after = {}
        app._set_schedule_notice = lambda text: None
        # Force a failure inside the tick (due campaign + dirty
        # check raising) — it must be logged, not swallowed.
        app._form_dirty = lambda: 1 / 0
        with self.assertLogs("mailforge", level="ERROR") as cm:
            app._schedule_check()
        self.assertTrue(any("Schedule check failed" in m
                            for m in cm.output), cm.output)

    def test_l2_dry_run_legacy_path_dedupes_cc_against_to(self):
        # No simulation: CC'ing the To must not count twice.
        summary = mf.dry_run_summary(
            [dict(email="x@example.com")], 0, 0,
            dict(cc=["x@example.com"], bcc=[]))
        self.assertIn("Recipients counting CC/BCC: 1 (1 per message)",
                      summary)
        summary2 = mf.dry_run_summary(
            [dict(email="x@example.com"), dict(email="y@example.com")],
            0, 0, dict(cc=["x@example.com"], bcc=[]))
        # x@: 1 recipient (To == CC); y@: 2 (To + CC). Total 3.
        self.assertIn("Recipients counting CC/BCC: 3 (2 per message)",
                      summary2)


class TestBundleA21(TempStoreCase):
    """v2.1 Bundle A: uncertain delivery (M1). Tests first — all
    fail on v2.0.0: a send-phase disconnect is marked a plain
    failure there, and a resume blindly retries it."""

    def _var(self, value=""):
        class Var:
            def __init__(self, v): self.v = v
            def get(self): return self.v
            def set(self, v): self.v = v
            def insert(self, i, v): self.v = v
            def delete(self, a, b): self.v = ""
        return Var(value)

    def _resume_app(self, contacts):
        app = make_worker_app()
        app.send_state = dict(running=False, paused=False, stop=False)
        app._loaded_campaign_id = "c1"
        app.store.data["campaigns"] = [dict(
            id="c1", name="C", list="L", template="T")]
        app.store.data["campaign_progress"]["id:c1"] = dict(
            sent_emails=["s@example.com"],
            failed_emails=["f@example.com"],
            uncertain_emails=["u@example.com"],
            list="L", template="T", campaign_id="c1")
        app.camp_name = self._var("C")
        app.camp_reply = self._var("")
        app._campaign_inputs = lambda: (
            dict(name="L", id="l1", contacts=contacts),
            dict(name="T", id="t1", subject="Hi", body="B"), 0)
        app._campaign_numbers = lambda quiet=False: (0, 50, 0.0)
        app._campaign_options = lambda quiet=False: dict(
            footer="", domain_delay=0, cc=[], bcc=[], dry_run=False,
            auto_suppress=False, subject_b="", ab_enabled=False,
            attachments=[], schedule_at="", window_start="",
            window_end="", auto_resume=False)
        app._preflight = lambda quiet=False: []
        app._update_button_states = lambda: None
        app.store.data["servers"] = [srv_dict("a", "h1")]
        return app

    def test_m1_send_phase_disconnect_marks_uncertain_not_failed(self):
        app = make_worker_app()
        class FakeConn:
            def send_message(self, msg):
                raise smtplib.SMTPServerDisconnected(
                    "Connection unexpectedly closed")
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        try:
            app._send_worker(
                dict(name="L", contacts=[dict(email="x@example.com")]),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"),
                0, [srv_dict("a", "h1")], camp_name="k", options={})
        finally:
            mf.smtp_connect = orig
        prog = app.store.data["campaign_progress"].get("k", {})
        self.assertEqual(prog.get("uncertain_emails", []),
                         ["x@example.com"])
        self.assertEqual(prog.get("failed_emails", []), [])
        rows = [r for r in app.store.data["log"]
                if r["email"] == "x@example.com"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertIn("delivery uncertain", rows[0]["error"])

    def test_m1_mark_uncertain_moves_between_sets(self):
        app = make_worker_app()
        app._mark_progress_failed("k", "x@example.com", uncertain=True)
        prog = app.store.data["campaign_progress"]["k"]
        self.assertEqual(prog["uncertain_emails"], ["x@example.com"])
        self.assertEqual(prog["failed_emails"], [])
        # A later certain failure supersedes the uncertainty.
        app._mark_progress_failed("k", "x@example.com")
        prog = app.store.data["campaign_progress"]["k"]
        self.assertEqual(prog["failed_emails"], ["x@example.com"])
        self.assertEqual(prog["uncertain_emails"], [])
        # A later send clears both.
        app._mark_progress_failed("k", "x@example.com", uncertain=True)
        app._mark_progress_sent("k", "x@example.com")
        prog = app.store.data["campaign_progress"]["k"]
        self.assertEqual(prog["sent_emails"], ["x@example.com"])
        self.assertEqual(prog["failed_emails"], [])
        self.assertEqual(prog["uncertain_emails"], [])

    def test_m1_validate_data_keeps_uncertain_emails(self):
        data, err = mf.validate_data({
            "campaign_progress": {"id:c1": dict(
                sent_emails=[], failed_emails=[],
                uncertain_emails=["u@example.com"],
                name="C", list="L", template="T", campaign_id="c1")}})
        self.assertEqual(err, "")
        self.assertEqual(
            data["campaign_progress"]["id:c1"]["uncertain_emails"],
            ["u@example.com"])
        _d, err2 = mf.validate_data({
            "campaign_progress": {"id:c1": dict(
                sent_emails=[], failed_emails=[],
                uncertain_emails="not-a-list")}})
        self.assertTrue(err2)

    def _run_resume(self, app, answers, auto=False):
        sent = []
        class FakeConn:
            def send_message(self, msg):
                sent.append(msg["To"]); return {}
            def quit(self): pass
            def close(self): pass
        orig_conn = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        orig_ask = mf.messagebox.askyesno
        it = iter(answers)
        mf.messagebox.askyesno = lambda *a, **k: next(it)
        try:
            self.assertTrue(app._start_send(auto=auto))
            app.send_thread.join(timeout=10)
        finally:
            mf.smtp_connect = orig_conn
            mf.messagebox.askyesno = orig_ask
        self.assertFalse(app.send_thread.is_alive())
        return sent

    def test_m1_resume_retries_certain_only_when_uncertain_declined(self):
        contacts = [dict(email=e) for e in (
            "s@example.com", "f@example.com",
            "u@example.com", "n@example.com")]
        app = self._resume_app(contacts)
        # Resume: yes. Retry the uncertain one too: no.
        sent = self._run_resume(app, [True, False])
        self.assertEqual(sorted(sent),
                         ["f@example.com", "n@example.com"])
        prog = app.store.data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["uncertain_emails"], ["u@example.com"])
        self.assertEqual(prog["failed_emails"], [])

    def test_m1_resume_retries_uncertain_when_confirmed(self):
        contacts = [dict(email=e) for e in (
            "s@example.com", "f@example.com",
            "u@example.com", "n@example.com")]
        app = self._resume_app(contacts)
        # Resume: yes. Retry the uncertain one too: yes.
        sent = self._run_resume(app, [True, True])
        self.assertEqual(sorted(sent), ["f@example.com",
                                        "n@example.com",
                                        "u@example.com"])
        # Everything sent, so the run completes and progress may
        # be cleared outright — either way nothing stays uncertain.
        prog = app.store.data["campaign_progress"].get("id:c1", {})
        self.assertEqual(prog.get("uncertain_emails", []), [])
        self.assertEqual(prog.get("failed_emails", []), [])

    def test_m1_auto_resume_skips_uncertain(self):
        contacts = [dict(email=e) for e in (
            "s@example.com", "f@example.com",
            "u@example.com", "n@example.com")]
        app = self._resume_app(contacts)
        sent = self._run_resume(app, [], auto=True)
        self.assertEqual(sorted(sent),
                         ["f@example.com", "n@example.com"])
        prog = app.store.data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["uncertain_emails"], ["u@example.com"])


class TestBundleB21(TempStoreCase):
    """v2.1 Bundle B: L2 user-visible swallow sweep + L3
    send_one delivery-uncertain wording. Tests first — all fail
    on v2.0.0 + Bundle A (send_one is untagged there; the three
    swallows are silent there)."""

    def test_l3_send_one_tags_send_phase_disconnect(self):
        class FakeConn:
            def send_message(self, msg):
                raise smtplib.SMTPServerDisconnected(
                    "Connection unexpectedly closed")
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        try:
            with self.assertRaises(mf.SendPhaseDisconnectError):
                mf.send_one(srv_dict("a", "h1"),
                            dict(email="me@example.com", name="Me"),
                            dict(name="T", subject="Hi", body="B",
                                 format="Plain text"))
        finally:
            mf.smtp_connect = orig

    def test_l3_send_one_connect_disconnect_stays_untagged(self):
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: (_ for _ in ()).throw(
            smtplib.SMTPServerDisconnected("dropped during connect"))
        try:
            with self.assertRaises(smtplib.SMTPServerDisconnected) as cm:
                mf.send_one(srv_dict("a", "h1"),
                            dict(email="me@example.com", name="Me"),
                            dict(name="T", subject="Hi", body="B",
                                 format="Plain text"))
            self.assertNotIsInstance(cm.exception,
                                     mf.SendPhaseDisconnectError)
        finally:
            mf.smtp_connect = orig

    def test_l3_uncertain_error_text(self):
        plain = mf._uncertain_error_text(
            smtplib.SMTPServerDisconnected("dropped"))
        self.assertNotIn("delivery uncertain", plain)
        tagged = mf._uncertain_error_text(mf.SendPhaseDisconnectError(
            smtplib.SMTPServerDisconnected("dropped after send")))
        self.assertIn("delivery uncertain", tagged)
        self.assertIn("check before retrying", tagged)

    def test_l2_periodic_flush_failure_is_logged(self):
        app = mf.App.__new__(mf.App)
        app.after = lambda ms, fn=None: None
        def boom(): raise RuntimeError("disk full")
        app._flush_save = boom
        with self.assertLogs("mailforge", level="ERROR") as cm:
            app._periodic_flush()
        self.assertTrue(any("Periodic flush failed" in m
                            for m in cm.output), cm.output)

    def test_l2_schedule_notice_failure_is_logged(self):
        app = mf.App.__new__(mf.App)
        class BrokenLabel:
            def config(self, **kw):
                raise RuntimeError("widget destroyed")
        app.__dict__["dash_notice"] = BrokenLabel()
        with self.assertLogs("mailforge", level="WARNING") as cm:
            app._set_schedule_notice("hello")
        self.assertTrue(any("Schedule notice" in m
                            for m in cm.output), cm.output)

    def test_l2_schedule_rearm_failure_is_logged(self):
        app = mf.App.__new__(mf.App)
        app.store = mf.Store()
        app.store.data["campaigns"] = []
        app.send_state = dict(running=False, paused=False, stop=False)
        app._aux_running = lambda: False
        app._auto_resume_campaign = ""
        def boom_after(ms, fn=None):
            raise RuntimeError("tk gone")
        app.after = boom_after
        app._schedule_declined = set()
        app._schedule_retry_after = {}
        app._set_schedule_notice = lambda text: None
        with self.assertLogs("mailforge", level="ERROR") as cm:
            app._schedule_check()
        self.assertTrue(any("re-arm" in m for m in cm.output), cm.output)

    def test_l2_form_state_failure_is_logged(self):
        app = mf.App.__new__(mf.App)
        class BrokenWidget:
            def get(self):
                raise RuntimeError("widget destroyed")
        app.camp_name = BrokenWidget()
        with self.assertLogs("mailforge", level="ERROR") as cm:
            self.assertIsNone(app._form_state())
        self.assertTrue(any("form state" in m.lower()
                            for m in cm.output), cm.output)

class _ResumeAppMixin:
    """Shared resume-app builder (v2.2): the same helper
    TestBundleA21 defines, factored out so the v2.2 classes
    can use it without subclassing A21 and re-running its
    tests (which would inflate the suite count)."""

    def _var(self, value=""):
        class Var:
            def __init__(self, v): self.v = v
            def get(self): return self.v
            def set(self, v): self.v = v
            def insert(self, i, v): self.v = v
            def delete(self, a, b): self.v = ""
        return Var(value)

    def _resume_app(self, contacts):
        app = make_worker_app()
        app.send_state = dict(running=False, paused=False, stop=False)
        app._loaded_campaign_id = "c1"
        app.store.data["campaigns"] = [dict(
            id="c1", name="C", list="L", template="T")]
        app.store.data["campaign_progress"]["id:c1"] = dict(
            sent_emails=["s@example.com"],
            failed_emails=["f@example.com"],
            uncertain_emails=["u@example.com"],
            list="L", template="T", campaign_id="c1")
        app.camp_name = self._var("C")
        app.camp_reply = self._var("")
        app._campaign_inputs = lambda: (
            dict(name="L", id="l1", contacts=contacts),
            dict(name="T", id="t1", subject="Hi", body="B"), 0)
        app._campaign_numbers = lambda quiet=False: (0, 50, 0.0)
        app._campaign_options = lambda quiet=False: dict(
            footer="", domain_delay=0, cc=[], bcc=[], dry_run=False,
            auto_suppress=False, subject_b="", ab_enabled=False,
            attachments=[], schedule_at="", window_start="",
            window_end="", auto_resume=False)
        app._preflight = lambda quiet=False: []
        app._update_button_states = lambda: None
        app.store.data["servers"] = [srv_dict("a", "h1")]
        return app


    def _run_start_over(self, app, answers):
        sent = []
        class FakeConn:
            def send_message(self, msg):
                sent.append(msg["To"]); return {}
            def quit(self): pass
            def close(self): pass
        orig_conn = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        orig_ask = mf.messagebox.askyesno
        orig_err = mf.messagebox.showerror
        prompts = []
        it = iter(answers)
        def ask(*a, **k):
            prompts.append(a[1] if len(a) > 1 else "")
            return next(it)
        mf.messagebox.askyesno = ask
        mf.messagebox.showerror = lambda *a, **k: None
        try:
            started = app._start_send(auto=False)
            if started:
                app.send_thread.join(timeout=10)
        finally:
            mf.smtp_connect = orig_conn
            mf.messagebox.askyesno = orig_ask
            mf.messagebox.showerror = orig_err
        return started, sent, prompts


class TestBundleA22(_ResumeAppMixin, TempStoreCase):
    """v2.2 Bundle A: L1 — a recipient must never sit in both
    failed_emails and uncertain_emails at once. Tests first —
    all fail on v2.1.0 (the uncertain branch returns early
    without discarding from failed; validate_data never
    normalises across lists)."""

    def test_l1_mark_uncertain_discards_from_failed(self):
        app = make_worker_app()
        app._mark_progress_failed("k", "x@example.com")
        app._mark_progress_failed("k", "x@example.com", uncertain=True)
        prog = app.store.data["campaign_progress"]["k"]
        self.assertEqual(prog["uncertain_emails"], ["x@example.com"])
        self.assertEqual(prog["failed_emails"], [])
        # And the reverse direction still holds (v2.1 behaviour):
        # a later certain failure supersedes the uncertainty.
        app._mark_progress_failed("k", "x@example.com")
        prog = app.store.data["campaign_progress"]["k"]
        self.assertEqual(prog["failed_emails"], ["x@example.com"])
        self.assertEqual(prog["uncertain_emails"], [])

    def test_l1_validate_data_normalises_dual_listed(self):
        # A v2.1 file can already contain a dual-listed address
        # (certain failure in run 1, disconnect on resume in run
        # 2) — loading it must normalise, not carry it silently.
        data, err = mf.validate_data({
            "campaign_progress": {"id:c1": dict(
                sent_emails=[], failed_emails=["d@example.com"],
                uncertain_emails=["d@example.com"],
                name="C", list="L", template="T", campaign_id="c1")}})
        self.assertEqual(err, "")
        prog = data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["uncertain_emails"], ["d@example.com"])
        self.assertEqual(prog["failed_emails"], [])
        # A confirmed send wins over both other lists.
        data, err = mf.validate_data({
            "campaign_progress": {"id:c1": dict(
                sent_emails=["s@example.com"],
                failed_emails=["s@example.com"],
                uncertain_emails=["s@example.com"],
                name="C", list="L", template="T", campaign_id="c1")}})
        self.assertEqual(err, "")
        prog = data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["sent_emails"], ["s@example.com"])
        self.assertEqual(prog["failed_emails"], [])
        self.assertEqual(prog["uncertain_emails"], [])


    def test_l1_resume_prompt_counts_moved_recipient_once(self):
        contacts = [dict(email=e) for e in (
            "s@example.com", "f@example.com",
            "u@example.com", "n@example.com")]
        app = self._resume_app(contacts)
        # f failed certainly in run 1, then disconnected on
        # resume in run 2: it must now be uncertain only.
        app._mark_progress_failed("id:c1", "f@example.com",
                                  uncertain=True)
        prog = app.store.data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["failed_emails"], [])
        self.assertEqual(sorted(prog["uncertain_emails"]),
                         ["f@example.com", "u@example.com"])
        # Resume? Yes. Retry the uncertain ones too? No.
        started, sent, prompts = self._run_start_over(app, [True, False])
        self.assertTrue(started)
        self.assertIn("2 delivery-uncertain", prompts[0])
        self.assertNotIn("failure(s) that will be retried", prompts[0])
        self.assertEqual(sorted(sent), ["n@example.com"])




class TestBundleB22(_ResumeAppMixin, TempStoreCase):
    """v2.2 Bundle B: L2 — uncertain deliveries counted
    separately in the finish line and in Reports analytics
    (stored log status stays "failed"); L3 — start-over
    re-warns about uncertain recipients. Tests first — all
    fail on v2.1.0 + Bundle A."""

    def test_l2_worker_finish_line_counts_uncertain_separately(self):
        app = make_worker_app()
        said = []
        app._say = said.append
        class FakeConn:
            def send_message(self, msg):
                raise smtplib.SMTPServerDisconnected(
                    "Connection unexpectedly closed")
            def quit(self): pass
            def close(self): pass
        orig = mf.smtp_connect
        mf.smtp_connect = lambda server: FakeConn()
        try:
            app._send_worker(
                dict(name="L", contacts=[dict(email="x@example.com")]),
                dict(name="T", subject="Hi", body="B",
                     format="Plain text"),
                0, [srv_dict("a", "h1")], camp_name="k", options={})
        finally:
            mf.smtp_connect = orig
        finish = [m for m in said if m.startswith("Finished.")]
        self.assertEqual(len(finish), 1)
        self.assertIn("Failed: 0", finish[0])
        self.assertIn("Uncertain (new): 1", finish[0])
        # The run is NOT completed — progress (the only record
        # of the uncertainty) must be kept, not wiped.
        prog = app.store.data["campaign_progress"].get("k", {})
        self.assertEqual(prog.get("uncertain_emails", []),
                         ["x@example.com"])
        # The stored log row is unchanged: status "failed".
        rows = [r for r in app.store.data["log"]
                if r["email"] == "x@example.com"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertIn("delivery uncertain", rows[0]["error"])

    def test_l2_analytics_uncertain_bucket(self):
        log = [
            dict(status="sent", campaign="C", template="T",
                 variant="A", server="S"),
            dict(status="failed", campaign="C", template="T",
                 variant="A", server="S", error="550 user unknown"),
            dict(status="failed", campaign="C", template="T",
                 variant="A", server="S",
                 error="Server closed the connection "
                       f"({mf.UNCERTAIN_DELIVERY_NOTE})"),
            dict(status="failed", campaign="C", template="T",
                 variant="A", server="S"),
        ]
        stats = mf.log_analytics(log)
        self.assertEqual(stats["total"]["sent"], 1)
        self.assertEqual(stats["total"]["failed"], 2)
        self.assertEqual(stats["total"]["uncertain"], 1)
        self.assertEqual(stats["by_campaign"]["C"]["uncertain"], 1)
        self.assertEqual(stats["by_campaign"]["C"]["failed"], 2)


    def test_l3_start_over_warns_and_can_cancel(self):
        contacts = [dict(email=e) for e in (
            "s@example.com", "f@example.com",
            "u@example.com", "n@example.com")]
        app = self._resume_app(contacts)
        # Resume? No. Start over despite the uncertain one? No.
        started, sent, prompts = self._run_start_over(app, [False, False])
        self.assertFalse(started)
        self.assertEqual(sent, [])
        self.assertEqual(len(prompts), 2)
        self.assertIn("delivery-uncertain", prompts[1])
        self.assertIn("may already have been delivered", prompts[1])
        # Progress is kept untouched.
        prog = app.store.data["campaign_progress"]["id:c1"]
        self.assertEqual(prog["uncertain_emails"], ["u@example.com"])
        self.assertEqual(prog["failed_emails"], ["f@example.com"])

    def test_l3_start_over_confirmed_mails_everyone(self):
        contacts = [dict(email=e) for e in (
            "s@example.com", "f@example.com",
            "u@example.com", "n@example.com")]
        app = self._resume_app(contacts)
        # Resume? No. Start over despite the uncertain one? Yes.
        started, sent, prompts = self._run_start_over(app, [False, True])
        self.assertTrue(started)
        self.assertFalse(app.send_thread.is_alive())
        self.assertEqual(sorted(sent), [
            "f@example.com", "n@example.com",
            "s@example.com", "u@example.com"])
        self.assertEqual(len(prompts), 2)

class TestBundleA23(TempStoreCase):
    """v2.3 Bundle A: L1 — the analytics "Sent %" rate must count
    uncertain deliveries in its denominator, or a campaign with
    10 sent / 0 failed / 10 uncertain reads "100%". Tests first —
    all fail on v2.2.0 (denominator is sent + failed only)."""

    def test_l1_rate_includes_uncertain(self):
        self.assertEqual(
            mf.analytics_rate(dict(sent=10, failed=0, uncertain=10)),
            "50%")

    def test_l1_rate_unchanged_without_uncertain(self):
        self.assertEqual(
            mf.analytics_rate(dict(sent=10, failed=0, uncertain=0)),
            "100%")
        self.assertEqual(
            mf.analytics_rate(dict(sent=5, failed=5, uncertain=0)),
            "50%")

    def test_l1_rate_empty_bucket(self):
        self.assertEqual(
            mf.analytics_rate(dict(sent=0, failed=0, uncertain=0)),
            "-")
        # Uncertain-only attempts are attempted deliveries too.
        self.assertEqual(
            mf.analytics_rate(dict(sent=0, failed=0, uncertain=4)),
            "0%")


class TestBundleB23(TempStoreCase):
    """v2.3 Bundle B: L2 — uncertain rows get a distinct amber
    "uncertain" tag in the send log instead of the plain red
    "failed" tag. Tests first — all fail on v2.2.0 + Bundle A."""

    def test_l2_uncertain_row_tag(self):
        self.assertEqual(
            mf.log_row_tag("failed",
                           "Server closed the connection "
                           f"({mf.UNCERTAIN_DELIVERY_NOTE})"),
            "uncertain")

    def test_l2_plain_failure_row_tag(self):
        self.assertEqual(mf.log_row_tag("failed", "550 user unknown"),
                         "failed")
        self.assertEqual(mf.log_row_tag("failed", ""), "failed")

    def test_l2_other_row_tags(self):
        self.assertEqual(mf.log_row_tag("sent", ""), "sent")
        self.assertEqual(mf.log_row_tag("skipped (cap)", ""), "skipped")
        self.assertEqual(mf.log_row_tag("paused", ""), "skipped")
        # Anything else leaves the zebra to the caller.
        self.assertIsNone(mf.log_row_tag("other", ""))

    def test_l2_cell_text_fits(self):
        # Bundle C helper (width-aware tooltip threshold): a
        # 46-char note fits the stretched ~390 px Notes column,
        # a 60-char note does not.
        self.assertTrue(mf.cell_text_fits("x" * 46, 390))
        self.assertFalse(mf.cell_text_fits("x" * 60, 390))
        self.assertTrue(mf.cell_text_fits("x" * 17, 120))
        self.assertFalse(mf.cell_text_fits(
            "smtp.office365.outlook.com:587", 120))


class TestBundleA24(TempStoreCase):
    """v2.4 Bundle A: L1 — the honest "Sent %" rate must leave
    the app in the Analytics CSV export (per group row and the
    Total row), and L3.1 — analytics_rate must round half-up, so
    1/8 = 12.5% displays "13%", not "12%". Tests first — all fail
    on v2.3.0 (no sent_pct column exists; rate rounds half-even)."""

    def _log_10_0_10(self):
        # 10 sent + 10 uncertain (note-tagged failed rows) for
        # campaign C, plus 1 sent for campaign D.
        log = [dict(status="sent", campaign="C", template="T",
                    variant="A", server="S") for _ in range(10)]
        log += [dict(status="failed", campaign="C", template="T",
                     variant="A", server="S",
                     error="Server closed the connection "
                           f"({mf.UNCERTAIN_DELIVERY_NOTE})")
                for _ in range(10)]
        log.append(dict(status="sent", campaign="D", template="T",
                        variant="A", server="S"))
        return log

    def test_l1_export_rows_carry_sent_pct(self):
        stats = mf.log_analytics(self._log_10_0_10())
        rows = mf.analytics_csv_rows(stats)
        self.assertEqual(rows[0][-1], "sent_pct")
        # Total row: 11 sent / (11 + 10 uncertain) = 52%.
        self.assertEqual(rows[1][0], "Total")
        self.assertEqual(rows[1][-1], "52%")
        # Campaign C row: 10/0/10 reads "50%" in the file too,
        # not "100%" as a hand recompute would give.
        camp_c = [r for r in rows if r[0] == "Campaign"
                  and r[1] == "C"]
        self.assertEqual(len(camp_c), 1)
        self.assertEqual(camp_c[0][-1], "50%")
        # Campaign D row: 1/0/0 stays "100%".
        camp_d = [r for r in rows if r[0] == "Campaign"
                  and r[1] == "D"]
        self.assertEqual(len(camp_d), 1)
        self.assertEqual(camp_d[0][-1], "100%")

    def test_l1_export_total_rate_empty(self):
        stats = mf.log_analytics([])
        rows = mf.analytics_csv_rows(stats)
        self.assertEqual(rows[1][0], "Total")
        self.assertEqual(rows[1][-1], "-")

    def test_l1_rate_half_up_rounding(self):
        # 1/8 = 12.5% must read "13%" (half-up), not "12%"
        # (Python's round-half-even formatting).
        self.assertEqual(
            mf.analytics_rate(dict(sent=1, failed=7, uncertain=0)),
            "13%")
        self.assertEqual(
            mf.analytics_rate(dict(sent=3, failed=5, uncertain=0)),
            "38%")
        self.assertEqual(
            mf.analytics_rate(dict(sent=5, failed=3, uncertain=0)),
            "63%")
        self.assertEqual(
            mf.analytics_rate(dict(sent=1, failed=3, uncertain=0)),
            "25%")


class TestBundleA25(TempStoreCase):
    """v2.5 Bundle A: L1 — paused ("other") recipients must be
    visible per-group in the Analytics dialog, not only in the
    CSV export and the total label. Tests first — all fail on
    v2.4.0 (no analytics_dialog_rows helper exists; the dialog
    tree has no "Other" column)."""

    def _log_paused(self):
        # Campaign C: 1 sent + 1 paused-server-failing (auto-
        # pause on the first contact — bad From / wrong password).
        # Campaign P: 2 paused-local-error rows, nothing else.
        return [
            dict(status="sent", campaign="C", template="T",
                 variant="A", server="S"),
            dict(status="paused-server-failing", campaign="C",
                 template="T", variant="A", server="S",
                 error="all servers failing"),
            dict(status="paused-local-error", campaign="P",
                 template="T", variant="A", server="S",
                 error="bad From address"),
            dict(status="paused-local-error", campaign="P",
                 template="T", variant="A", server="S",
                 error="bad From address"),
        ]

    def test_l1_paused_recipients_visible_per_group(self):
        stats = mf.log_analytics(self._log_paused())
        rows = mf.analytics_dialog_rows(stats)
        # Columns: group, name, sent, failed, uncertain, skipped,
        # other, rate — same order as the CSV export.
        camp_c = [r for r in rows if r[0] == "Campaign"
                  and r[1] == "C"]
        self.assertEqual(len(camp_c), 1)
        self.assertEqual(camp_c[0][6], 1)  # other = 1, not hidden
        self.assertEqual(camp_c[0][2], 1)  # sent = 1
        self.assertEqual(camp_c[0][7], "100%")  # rate excludes other

    def test_l1_all_paused_campaign_not_empty(self):
        stats = mf.log_analytics(self._log_paused())
        rows = mf.analytics_dialog_rows(stats)
        camp_p = [r for r in rows if r[0] == "Campaign"
                  and r[1] == "P"]
        self.assertEqual(len(camp_p), 1)
        # Was all zeros with rate "-" — indistinguishable from a
        # group with no activity at all. Now the pause shows.
        self.assertEqual(camp_p[0][6], 2)
        self.assertEqual(camp_p[0][7], "-")

    def test_l1_rate_excludes_other(self):
        # A paused recipient was never attempted, so it is not
        # an attempt — 10 sent + 10 paused still reads "100%".
        self.assertEqual(
            mf.analytics_rate(dict(sent=10, failed=0, uncertain=0,
                                   skipped=0, other=10)),
            "100%")


class TestBundleC25(TempStoreCase):
    """v2.5 Bundle C: L3 — the export and the dialog must agree
    on the cross-tab group name. Tests first — fails on v2.4.0
    (the export writes "Campaign x variant", the dialog
    "Campaign × variant")."""

    def test_l3_cross_tab_group_name_matches(self):
        log = [dict(status="sent", campaign="C", template="T",
                    variant="B", server="S")]
        stats = mf.log_analytics(log)
        csv_rows = mf.analytics_csv_rows(stats)
        dlg_rows = mf.analytics_dialog_rows(stats)
        csv_titles = {r[0] for r in csv_rows[1:]}
        dlg_titles = {r[0] for r in dlg_rows}
        self.assertIn("Campaign × variant", csv_titles)
        self.assertIn("Campaign × variant", dlg_titles)
        self.assertNotIn("Campaign x variant", csv_titles)
        self.assertNotIn("Campaign x variant", dlg_titles)


if __name__ == "__main__":
    unittest.main()
