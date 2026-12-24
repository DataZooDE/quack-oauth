"""What the requests of a token check look like, when they stop and who waits for them, seen from SQL.

Run: python3 -m unittest discover -s test/security -v
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import itertools
import tempfile
import threading
import time
import unittest

from idp_site import certificate, Site
import test_check_hardening
from test_check_hardening import SigningKey, Statements
from test_failed_requests import AUDIENCE, configure, decide, ISSUER, MODES


BAD = {"silent": lambda reply: reply.silence(), "pause": lambda reply: reply.send(500, {})}


class RequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert test_check_hardening.DRIVER.is_file(), "Build native security driver first"
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.key = SigningKey(cls.work.name, "key-1")
        cls.jwt = cls.key.token(iss=ISSUER, aud=AUDIENCE, sub="u", exp=int(time.time()) + 3600)

    def at_once(self, run, cases):
        """The cases of a test, several at a time, as each waits most of the time."""
        with ThreadPoolExecutor(8) as pool:
            results = [(case, pool.submit(run, *case)) for case in cases]
        for case, result in results:
            with self.subTest(case=case):
                result.result()

    def database(self, **options):
        db = Statements(**options)
        self.addCleanup(db.close)
        return db

    def site(self, answer=None, tls=None):
        site = Site(answer or self.good, tls)
        self.addCleanup(site.close)
        return site

    def good(self, reply, request):
        if request.path.startswith("/keys"):
            reply.send(200, {"keys": [self.key.jwk]})
        else:
            reply.send(200, {"active": True, "sub": "u", "aud": AUDIENCE, "user": {"id": 7}})

    def ready(self, mode, answer=None, **options):
        site, db = self.site(answer), self.database(**options)
        configure(db, mode, site.url)
        return site, db

    def token(self, mode):
        return self.jwt if mode == "jwks" else "opaque-1"

    # --- What is sent -------------------------------------------------------------------------------------------

    def test_the_bytes_of_the_requests(self):
        basic = "Basic " + base64.b64encode(b"app%id:s3cret+/&: x").decode()
        form = "application/x-www-form-urlencoded"
        expected = {
            "jwks": ("GET", "/keys?b=2&a=1", None, None, ""),
            "introspect": ("POST", "/check?b=2&a=1", form, basic, "token=t%2F%2B%3D%26&token_type_hint=access_token"),
            "tokeninfo": ("POST", "/check?b=2&a=1", form, None, "access_token=t%2F%2B%3D%26"),
            "github_check": ("POST", "/check?b=2&a=1", "application/json", basic, '{"access_token":"t/+=&"}'),
        }
        for mode, (method, path, content_type, authorization, body) in expected.items():
            with self.subTest(mode):
                site, db = self.site(), self.database()
                db.sql("admin", f"CREATE SECRET s (TYPE quack_oauth_server, jwks_uri '{site.url}/keys?b=2&a=1', "
                                f"introspection_endpoint '{site.url}/check?b=2&a=1', "
                                "introspect_client_id 'app%id', introspect_client_secret 's3cret+/&: x')")
                db.sql("admin", "SET quack_oauth_server_secret_name = 's'")
                db.sql("admin", f"SET quack_oauth_validation_mode = '{mode}'")
                self.assertEqual(decide(db, self.jwt if mode == "jwks" else "t/+=&"), ("true", "ok"))
                sent, = site.requests
                self.assertEqual((sent.method, sent.path, sent.headers.get("content-type"),
                                  sent.headers.get("authorization"), sent.body),
                                 (method, path, content_type, authorization, body))
                self.assertEqual(sent.headers["accept"], "*/*")
                self.assertEqual(sent.headers["accept-encoding"], "identity")
                self.assertRegex(sent.headers["user-agent"], r"^quack-oauth/[^ ]+$")

    def test_one_repeat_after_a_second(self):
        good, once = self.good, {
            "500": lambda reply: reply.send(500, {}),
            "503": lambda reply: reply.send(503, {}),
            "dropped": lambda reply: reply.drop(),
        }
        def case(mode, name):
            site, db = self.ready(mode, lambda reply, request: good(reply, request) if len(site.requests) > 1
                                  else once[name](reply))
            self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))
            first, second = site.requests
            self.assertAlmostEqual(second.at - first.at, 1, delta=0.4)
            self.assertEqual((first.method, first.path, first.body), (second.method, second.path, second.body))
        self.at_once(case, itertools.product(MODES, once))

    def test_no_repeat_after_an_answer_that_stays(self):
        for status in (302, 400, 401, 403, 404):
            with self.subTest(status):
                site, db = self.ready("introspect", lambda reply, request: reply.send(status, {}))
                self.assertEqual(decide(db, "opaque-1")[0], "false")
                self.assertEqual(len(site.requests), 1)

    def test_a_short_Retry_After_is_obeyed(self):
        def case(mode, status):
            site, db = self.ready(mode, lambda reply, request: self.good(reply, request) if len(site.requests) > 1
                                  else reply.send(status, {}, [("Retry-After", "2")]))
            self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))
            first, second = site.requests
            self.assertAlmostEqual(second.at - first.at, 2, delta=0.4)
        self.at_once(case, itertools.product(MODES, (429, 503)))

    def test_a_long_Retry_After_is_a_failure_at_once(self):
        for mode in MODES:
            with self.subTest(mode):
                site, db = self.ready(mode, lambda reply, request: reply.send(429, {}, [("Retry-After", "60")]))
                started = time.monotonic()
                self.assertEqual(decide(db, self.token(mode)), ("false", "authn:jwks_fetch_failed"))
                self.assertLess(time.monotonic() - started, 1)
                self.assertEqual(len(site.requests), 1)

    def test_a_connection_is_used_again(self):
        site, db = self.ready("introspect")
        for token in ("t-1", "t-2", "t-3"):
            self.assertEqual(decide(db, token), ("true", "ok"))
        self.assertEqual(len({request.peer for request in site.requests}), 1)

    def test_an_address_that_cannot_be_used(self):
        for mode in MODES:
            with self.subTest(mode):
                db = self.database()
                configure(db, mode, "https://localhost:443abc")
                error = db.error("client", f"SELECT quack_oauth_check_token('{self.token(mode)}')")
                self.assertIn("Invalid Input Error: quack_oauth: a configured address cannot be used: ", error)
                self.assertNotIn("443abc", error)

    def test_how_long_a_decision_counts(self):
        for mode in MODES[1:]:
            with self.subTest(mode):
                site, db = self.ready(mode, env={"QUACK_OAUTH_INTROSPECT_CACHE_S": "4000"})
                self.assertEqual(db.value("admin", "SELECT current_setting('quack_oauth_introspect_cache_s')"), "300")

                def sent(token):
                    before = len(site.requests)
                    self.assertEqual(decide(db, token), ("true", "ok"))
                    return len(site.requests) - before
                self.assertEqual([sent("t-1"), sent("t-1")], [1, 0])
                db.sql("admin", "SET quack_oauth_introspect_cache_s = 0")
                self.assertEqual([sent("t-1"), sent("t-1")], [1, 1])
                db.sql("admin", "SET quack_oauth_introspect_cache_s = 2")
                self.assertEqual([sent("t-1"), sent("t-1")], [1, 0])
                time.sleep(2.1)
                self.assertEqual(sent("t-1"), 1)

    # --- When they stop -----------------------------------------------------------------------------------------

    def statements(self, mode):
        """Everything that checks a token."""
        return (f"SELECT quack_oauth_check_token('{self.token(mode)}')",
                f"SELECT quack_oauth_authorize_sql('{self.token(mode)}', '')",
                f"!authenticate session-1 {self.token(mode)}")

    def test_an_interrupted_check_is_an_error_and_ends_at_once(self):
        def case(name, mode, number):
            site, db = self.ready(mode, lambda reply, request: BAD[name](reply))
            db.sql("client", f"!start {self.statements(mode)[number]}")
            site.wait_for_request()
            time.sleep(0.2)
            started = time.monotonic()
            db.sql("client", "!interrupt")
            error = db.error("client", "!wait")
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertEqual(error, "INTERRUPT Error: Interrupted!")
            self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "0")
        self.at_once(case, itertools.product(BAD, MODES, range(3)))

    def test_an_interrupted_login_removes_the_old_principal(self):
        slow = {"on": False}
        site, db = self.ready("introspect", lambda reply, request: reply.silence() if slow["on"]
                              else self.good(reply, request))
        self.assertEqual(db.value("client", "!authenticate session-1 opaque-1"), "true")
        self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "1")
        site.wait_for_request()
        slow["on"] = True
        db.sql("client", "!start !authenticate session-1 opaque-2")
        site.wait_for_request()
        db.sql("client", "!interrupt")
        self.assertEqual(db.error("client", "!wait"), "INTERRUPT Error: Interrupted!")
        self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "0")

    def test_a_login_in_an_aborted_transaction_removes_the_old_principal(self):
        site, db = self.ready("introspect")
        self.assertEqual(db.value("client", "!authenticate session-1 opaque-1"), "true")
        db.sql("client", "CREATE TABLE one (id INTEGER PRIMARY KEY)")
        db.sql("client", "BEGIN")
        db.sql("client", "INSERT INTO one VALUES (1)")
        db.error("client", "INSERT INTO one VALUES (1)")
        # the transaction refuses before the check begins
        self.assertIn("Current transaction is aborted", db.error("client", "!authenticate session-1 opaque-2"))
        self.assertEqual(len(site.requests), 1)
        db.sql("client", "ROLLBACK")
        self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "0")

    def test_another_session_id_changes_nothing(self):
        _, db = self.ready("introspect")
        self.assertEqual(db.value("client", "!authenticate session-1 opaque-1"), "true")
        self.assertIn("exactly one host session", db.error("client", "!authenticate session-2 opaque-2"))
        self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "1")

    def test_an_interrupted_diagnose(self):
        site, db = self.ready("jwks", lambda reply, request: reply.silence())
        db.sql("client", "!start SELECT count(*) FROM quack_oauth_diagnose()")
        site.wait_for_request()
        db.sql("client", "!interrupt")
        self.assertEqual(db.error("client", "!wait"), "INTERRUPT Error: Interrupted!")

    def test_max_execution_time(self):
        def case(mode):
            site, db = self.ready(mode, lambda reply, request: reply.silence())
            if db.value("admin", "SELECT count(*) FROM duckdb_settings() WHERE name = 'max_execution_time'") == "0":
                self.skipTest("DuckDB 2.0 and later")
            db.sql("client", "SET max_execution_time = 500")
            started = time.monotonic()
            error = db.error("client", f"SELECT quack_oauth_check_token('{self.token(mode)}')")
            self.assertRegex(error, "^INTERRUPT Error: ")
            self.assertLess(time.monotonic() - started, 1.5)
        self.at_once(case, ((mode,) for mode in MODES))

    # --- When they are not allowed ------------------------------------------------------------------------------

    def test_without_external_access_a_check_that_needs_a_request_is_an_error(self):
        for mode in MODES:
            with self.subTest(mode):
                site, db = self.ready(mode)
                db.sql("admin", "SET enable_external_access = false")
                for statement in self.statements(mode) * 2:  # the second time no throttle may answer instead
                    self.assertEqual(db.error("client", statement),
                                     "Permission Error: quack_oauth: 127.0.0.1 cannot be reached: "
                                     "enable_external_access is false in this session")
                self.assertEqual(site.requests, [])
                self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "0")

    def test_without_external_access_what_is_known_goes_on(self):
        for mode in MODES:
            with self.subTest(mode):
                site, db = self.ready(mode)
                self.assertEqual(db.value("client", f"!authenticate session-1 {self.token(mode)}"), "true")
                db.sql("admin", "SET enable_external_access = false")
                self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))
                other = (SigningKey(self.work.name, "key-3").token(iss=ISSUER) if mode == "jwks" else "opaque-2")
                if mode == "jwks":
                    time.sleep(2.2)  # for two seconds a document is fresh and answers without a request
                self.assertIn("Permission Error", db.error("client", f"!authenticate session-1 {other}"))
                self.assertEqual(db.value("client", "SELECT count(*) FROM quack_oauth_current_principal()"), "0")
                self.assertEqual(len(site.requests), 1)

    def test_a_request_without_a_query(self):
        site, db = self.site(), self.database()
        db.sql("admin", "CALL enable_logging('HTTP')")
        self.assertEqual(db.value("host", f"!host setting 5000 {site.url}/keys?a=secret"), "200")
        self.assertIn(f"{site.url}/keys?a=redacted", db.value("admin", "SELECT message FROM duckdb_logs WHERE type = 'HTTP'"))
        db.sql("admin", "SET enable_external_access = false")
        self.assertEqual(db.error("host", f"!host setting 5000 {site.url}/keys"),
                         "Permission Error: quack_oauth: 127.0.0.1 cannot be reached: "
                         "enable_external_access is false in this database")
        self.assertEqual(db.value("host", f"!host allowed 5000 {site.url}/keys"), "200")
        self.assertEqual(len(site.requests), 2)

        silent = self.site(lambda reply, request: reply.silence())
        started = time.monotonic()
        self.assertEqual(db.value("host", f"!host allowed 300 {silent.url}/keys"), "no answer in time")
        self.assertLess(time.monotonic() - started, 1)

    # --- What is told -------------------------------------------------------------------------------------------

    def diagnosis(self, db):
        return tuple(db.sql("admin", "SELECT status, detail FROM quack_oauth_diagnose() "
                                     "WHERE component = 'idp_reachability'")[0])

    def test_diagnose_names_the_reason(self):
        tls = certificate(self.work.name)
        untrusted = self.site(tls=tls)
        db = self.database()
        configure(db, "jwks", untrusted.url)
        status, detail = self.diagnosis(db)
        self.assertEqual(status, "unreachable")
        self.assertRegex(detail, r"^uri=https://localhost:\d+/keys http_status=0 reason=the certificate of localhost ")

        broken = self.site(lambda reply, request: reply.send(503, {}))
        configure(db, "jwks", broken.url)
        self.assertEqual(self.diagnosis(db), ("unreachable", f"uri={broken.url}/keys http_status=503"))
        self.assertEqual(len(broken.requests), 1)

    def test_diagnose_without_external_access(self):
        site, db = self.ready("jwks")
        self.assertEqual(self.diagnosis(db)[0], "reachable")
        db.sql("admin", "SET enable_external_access = false")
        self.assertEqual(self.diagnosis(db), ("blocked", f"uri={site.url}/keys reason=external access is off"))
        self.assertEqual(len(site.requests), 1)

    def test_explain_and_prepare_send_nothing(self):
        site, db = self.ready("jwks")
        for statement in ("SELECT * FROM quack_oauth_diagnose()", f"SELECT quack_oauth_check_token('{self.jwt}')",
                          f"SELECT quack_oauth_authorize_sql('{self.jwt}', '')"):
            db.sql("client", f"EXPLAIN {statement}")
            db.sql("client", f"PREPARE p AS {statement}")
            db.sql("client", "DEALLOCATE p")
            self.assertEqual(site.requests, [], statement)
        db.sql("client", "PREPARE p AS SELECT count(*) FROM quack_oauth_diagnose()")
        db.sql("client", "EXECUTE p")
        self.assertEqual(len(site.requests), 1)

    def test_no_secret_reaches_a_text(self):
        token = "t0ken/+=&\"sec ret"
        basic = base64.b64encode(b"app:s3cret/+=&").decode()
        secrets = [token, "s3cret/+=&", basic, "query-value", "t0ken%2F", "t0ken%2f", "s3cret%2F", "t0ken/+=&\\"]
        answers = {"good": self.good, "503": lambda reply, request: reply.send(503, {"token": token}),
                   "dropped": lambda reply, request: reply.drop()}
        def case(mode, name):
            site, db = self.site(answers[name]), self.database()
            db.sql("admin", "CALL enable_logging(level = 'TRACE')")
            db.sql("setup", f"CREATE SECRET s (TYPE quack_oauth_server, "
                            f"jwks_uri '{site.url}/keys?key=query-value', "
                            f"introspection_endpoint '{site.url}/check?key=query-value', "
                            "introspect_client_id 'app', introspect_client_secret 's3cret/+=&')")
            db.sql("setup", "SET quack_oauth_server_secret_name = 's'")
            db.sql("setup", f"SET quack_oauth_validation_mode = '{mode}'")
            db.sql("admin", "CALL truncate_duckdb_logs()")  # the statements above are logged as they are
            texts = [db._run("client", f"!authenticate session-1 {self.jwt if mode == 'jwks' else token}")]
            texts.append(db._run("client", f"!authenticate session-1 {self.jwt if mode == 'jwks' else token}"))
            sent = len(site.requests)
            log = db.sql("admin", "SELECT message FROM duckdb_logs WHERE type = 'HTTP'")
            self.assertEqual(len(log), sent, log)
            path = "/keys" if mode == "jwks" else "/check"
            self.assertIn(f"{site.url}{path}?key=redacted", str(log))
            texts.append(db.sql("admin", "SELECT message FROM duckdb_logs WHERE type NOT IN ('QueryLog')"))
            texts.append(db.sql("client", "SELECT * FROM quack_oauth_audit_log()"))
            texts.append(db.sql("client", "SELECT * FROM quack_oauth_diagnose()"))
            for secret in [*secrets, self.jwt]:
                self.assertNotIn(secret, str(texts))
        self.at_once(case, itertools.product(MODES, answers))

    # --- Who is held up -----------------------------------------------------------------------------------------

    def test_a_request_and_its_pause_hold_up_nobody_else(self):
        """No request and no pause with the lock of the database held."""
        def case(name, mode):
            slow = {"on": False}
            site, db = self.ready(mode, lambda reply, request: BAD[name](reply) if slow["on"]
                                  else self.good(reply, request))
            self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))
            slow["on"] = True
            unknown = SigningKey(self.work.name, "key-2").token(iss=ISSUER) if mode == "jwks" else "opaque-2"
            site.wait_for_request()
            if mode == "jwks":
                time.sleep(2.2)  # the budget for key fetches
            db.sql("waits", f"!start SELECT quack_oauth_check_token('{unknown}')")
            site.wait_for_request()
            time.sleep(0.2)  # into the pause
            started = time.monotonic()
            self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))
            self.assertLess(time.monotonic() - started, 0.5)
            site.over.set()
            self.assertEqual(db.value("waits", "!wait"), "false")
        self.at_once(case, itertools.product(BAD, MODES))

    # --- One fetch of the keys for many sessions ----------------------------------------------------------------

    def gated(self, answer=None):
        """A site for keys that answers when `go` is set."""
        go = threading.Event()
        self.addCleanup(go.set)
        answer = answer or self.good

        def wait(reply, request):
            go.wait(30)
            answer(reply, request)
        site, db = self.ready("jwks", wait)
        return go, site, db

    def test_the_second_session_waits_for_the_running_fetch(self):
        go, site, db = self.gated()
        names = [f"s{i}" for i in range(6)]
        for name, statement in zip(names, self.statements("jwks") * 2):
            db.sql(name, f"!start {statement}")
        site.wait_for_request()
        time.sleep(0.3)
        go.set()
        for name in names:
            self.assertIn("true", db.value(name, "!wait"))
        self.assertEqual(len(site.requests), 1)
        self.assertEqual(decide(db, self.jwt), ("true", "ok"))

    def test_a_fetch_survives_the_session_that_started_it(self):
        for leave in ("!interrupt", "!interrupt and close"):
            for statement in self.statements("jwks"):
                with self.subTest(leave=leave, statement=statement[:40]):
                    go, site, db = self.gated()
                    db.sql("first", f"!start {statement}")
                    site.wait_for_request()
                    db.sql("second", f"!start {statement}")
                    time.sleep(0.2)
                    db.sql("first", "!interrupt")
                    self.assertEqual(db.error("first", "!wait"), "INTERRUPT Error: Interrupted!")
                    if leave != "!interrupt":
                        db.sql("first", "!close")
                    go.set()
                    self.assertIn("true", db.value("second", "!wait"))
                    self.assertEqual(len(site.requests), 1)

    def test_a_fetch_without_anybody_keeps_its_keys(self):
        go, site, db = self.gated()
        db.sql("first", f"!start SELECT quack_oauth_check_token('{self.jwt}')")
        site.wait_for_request()
        db.sql("first", "!interrupt")
        db.error("first", "!wait")
        go.set()
        time.sleep(0.3)
        self.assertEqual(decide(db, self.jwt), ("true", "ok"))
        self.assertEqual(len(site.requests), 1)

    def test_who_waits_can_be_interrupted(self):
        go, site, db = self.gated()
        check = f"SELECT quack_oauth_check_token('{self.jwt}')"
        db.sql("first", f"!start {check}")
        site.wait_for_request()
        db.sql("second", f"!start {check}")
        time.sleep(0.2)
        db.sql("second", "!interrupt")
        self.assertEqual(db.error("second", "!wait"), "INTERRUPT Error: Interrupted!")
        go.set()
        self.assertEqual(db.value("first", "!wait"), "true")

    def test_who_waits_does_not_hang_if_the_fetch_fails(self):
        failures = {
            "404": lambda reply, request: reply.send(404, {}),
            "dropped": lambda reply, request: reply.drop(),
            "HTML": lambda reply, request: reply.send(200, body=b"<html></html>"),
        }
        for name, fail in failures.items():
            for starter_leaves in (False, True):
                with self.subTest(site=name, starter_leaves=starter_leaves):
                    go, site, db = self.gated(fail)
                    for session in ("first", "second", "third"):
                        db.sql(session, f"!start SELECT quack_oauth_check_token('{self.jwt}')")
                        if session == "first":
                            site.wait_for_request()
                    time.sleep(0.2)
                    if starter_leaves:
                        db.sql("first", "!interrupt")
                        db.error("first", "!wait")
                    started = time.monotonic()
                    go.set()
                    for session in ("second", "third") if starter_leaves else ("first", "second", "third"):
                        self.assertEqual(db.value(session, "!wait"), "false")
                    self.assertLess(time.monotonic() - started, 5)

    def test_a_silent_provider_ends_every_wait(self):
        site, db = self.ready("jwks", lambda reply, request: reply.silence())
        started = time.monotonic()
        for session in ("first", "second", "third"):
            db.sql(session, f"!start SELECT quack_oauth_check_token('{self.jwt}')")
            time.sleep(0.1)
        for session in ("first", "second", "third"):
            self.assertEqual(db.value(session, "!wait"), "false")
        self.assertLess(time.monotonic() - started, 22)
        self.assertEqual(len(site.requests), 2)

    def test_the_database_closes_during_a_fetch(self):
        site = self.site(lambda reply, request: reply.silence())
        db = Statements()
        configure(db, "jwks", site.url)
        db.sql("first", f"!start SELECT quack_oauth_check_token('{self.jwt}')")
        site.wait_for_request()
        db.sql("first", "!interrupt")
        db.error("first", "!wait")
        started = time.monotonic()
        db.close()
        self.assertLess(time.monotonic() - started, 2)

    # --- Trust --------------------------------------------------------------------------------------------------

    def test_SSL_CERT_FILE_names_the_authorities(self):
        tls = certificate(self.work.name)
        for mode in MODES:
            with self.subTest(mode):
                site = self.site(tls=tls)
                db = self.database(env={"SSL_CERT_FILE": tls[0]})
                configure(db, mode, site.url)
                self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))


if __name__ == "__main__":
    unittest.main()
