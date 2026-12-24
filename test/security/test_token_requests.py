"""How login, refresh, device login and acquire get tokens and keep them, seen from SQL, with sites on localhost.

Run: python3 -m unittest discover -s test/security -v
"""

import base64
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qsl

from idp_site import certificate, closed_port, Site
import test_check_hardening
from test_check_hardening import Statements

FORM = "application/x-www-form-urlencoded"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
CONFIDENTIAL = {"client_id": "app%id", "client_secret": "s3cret+/&: x"}
BASIC = "Basic " + base64.b64encode(b"app%id:s3cret+/&: x").decode()


def fields(request):
    return dict(parse_qsl(request.body))


class Tokens:
    """A site that gives out at-1, at-2, ... and rt-1, rt-2, ...; `rotate` is off for one that keeps refresh tokens."""

    def __init__(self, expires_in=3600, rotate=True):
        self.lock = threading.Lock()
        self.count = 0
        self.expires_in = expires_in
        self.rotate = rotate

    def document(self, request):
        with self.lock:
            self.count += 1
            number = self.count
        out = {"access_token": f"at-{number}", "token_type": "Bearer"}
        if self.expires_in is not None:
            out["expires_in"] = self.expires_in
        if self.rotate and fields(request).get("grant_type") != "client_credentials":
            out["refresh_token"] = f"rt-{number}"
        return out

    def __call__(self, reply, request):
        if request.path.startswith("/device"):
            reply.send(200, {"device_code": "dc/+1", "user_code": "ABCD-EFGH", "verification_uri": "https://a.test/go",
                             "expires_in": 60, "interval": 1})
        else:
            reply.send(200, self.document(request))


class TokenRequestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert test_check_hardening.DRIVER.is_file(), "Build native security driver first"

    def database(self, **options):
        db = Statements(**options)
        self.addCleanup(db.close)
        return db

    def directory(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        return work.name

    def site(self, answer=None, **options):
        site = Site(answer or Tokens(), **options)
        self.addCleanup(site.close)
        return site

    def secret(self, db, site, name="c", kind="", storage="", session="admin", **values):
        """A client secret for the site; a value None is left out."""
        url = site if isinstance(site, str) else site.url
        given = {"token_endpoint": f"{url}/token", "client_id": "app", "client_secret": "s3cret", **values}
        options = "".join(f", {field} '{value}'" for field, value in given.items() if value is not None)
        db.sql(session, f"CREATE OR REPLACE {kind} SECRET {name} {storage} (TYPE quack_oauth{options})")

    def ready(self, answer=None, **values):
        site, db = self.site(answer), self.database()
        self.secret(db, site, **values)
        return site, db

    def gated(self, answer=None, **values):
        """A site that answers when `go` is set, and a database with a secret for it."""
        go, answer = threading.Event(), answer or Tokens()
        self.addCleanup(go.set)

        def wait(reply, request):
            go.wait(30)
            answer(reply, request)
        return go, *self.ready(wait, **values)

    def described(self, db, name="c", session="admin"):
        """persistent, storage, scope, and the fields that are not redacted"""
        return db.sql(session, "SELECT persistent, storage, scope, regexp_replace(secret_string, "
                               "';(expires_at|access_token|refresh_token)=[^;]*', '', 'g') "
                               f"FROM duckdb_secrets() WHERE name = '{name}'")

    def assert_in_seconds(self, text, seconds):
        self.assertRegex(text, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        at = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        self.assertAlmostEqual(at - datetime.now(timezone.utc).timestamp(), seconds, delta=5)


class BytesTests(TokenRequestCase):
    """What sites get. They are picky, so this does not change."""

    def sent(self, function, answer=None, **values):
        site, db = self.ready(answer, **values)
        db.value("client", f"SELECT {function}('c')")
        return site.requests

    def assert_request(self, request, path, authorization, body):
        self.assertEqual((request.method, request.path, request.headers.get("content-type"),
                          request.headers.get("authorization"), request.body),
                         ("POST", path, FORM, authorization, body))

    def test_login(self):
        for scope, body in {None: "grant_type=client_credentials",
                            "api://x/.default a+b": "grant_type=client_credentials&scope=api%3A%2F%2Fx%2F.default%20a%2Bb"
                            }.items():
            with self.subTest(scope):
                request, = self.sent("quack_oauth_login", scope=scope, **CONFIDENTIAL)
                self.assert_request(request, "/token", BASIC, body)

    def test_the_query_of_an_address_is_kept(self):
        site, db = self.site(), self.database()
        self.secret(db, site, token_endpoint=f"{site.url}/token?b=2&a=1")
        db.value("client", "SELECT quack_oauth_login('c')")
        self.assertEqual(site.requests[0].path, "/token?b=2&a=1")

    def test_refresh(self):
        begin = "grant_type=refresh_token&refresh_token=rt%2F%2B%3D%26"
        cases = {
            "a client with a secret": (CONFIDENTIAL, BASIC, "&client_id=app%25id"),
            "a public client": ({"client_id": "app%id", "client_secret": None}, None, "&client_id=app%25id"),
            "no client": ({"client_id": None, "client_secret": None}, None, ""),
            "a scope": ({"scope": "a b", **CONFIDENTIAL}, BASIC, "&scope=a%20b&client_id=app%25id"),
            "a public client with a scope": ({"scope": "a b", "client_id": "app", "client_secret": None}, None,
                                             "&scope=a%20b&client_id=app"),
        }
        for name, (values, authorization, end) in cases.items():
            with self.subTest(name):
                request, = self.sent("quack_oauth_refresh", refresh_token="rt/+=&", **values)
                self.assert_request(request, "/token", authorization, begin + end)

    def test_device_login(self):
        for name, (values, authorization) in {
                "a client with a secret": (CONFIDENTIAL, BASIC),
                "a public client": ({"client_id": "app%id", "client_secret": None}, None)}.items():
            with self.subTest(name):
                site, db = self.site(), self.database(stderr=subprocess.DEVNULL)
                self.secret(db, site, device_authorization_endpoint=f"{site.url}/device?a=1", scope="a b", **values)
                db.value("client", "SELECT quack_oauth_device_login('c')")
                asked, poll = site.requests
                self.assert_request(asked, "/device?a=1", authorization, "client_id=app%25id&scope=a%20b")
                # a form: whether its colons are percent-encoded makes no difference
                self.assertEqual(parse_qsl(poll.body), [("grant_type", DEVICE_GRANT), ("device_code", "dc/+1"),
                                                        ("client_id", "app%id")])
                self.assert_request(poll, "/token", authorization, poll.body)
                self.assertAlmostEqual(poll.at - asked.at, 1, delta=0.4)


class StoredTests(TokenRequestCase):
    """What becomes of the secret."""

    def test_the_result_is_the_end_of_the_new_token(self):
        for function in ("quack_oauth_login", "quack_oauth_refresh"):
            with self.subTest(function):
                site, db = self.ready(Tokens(expires_in=1234), refresh_token="rt-0")
                self.assert_in_seconds(db.value("client", f"SELECT {function}('c')"), 1234)
                self.assertEqual(db.value("other", "SELECT quack_oauth_acquire('c')"), "at-1")
                self.assertEqual(len(site.requests), 1)

    def test_a_refresh_token_is_replaced_or_kept(self):
        for rotate, expected in ((True, ["rt-0", "rt-1", "rt-2"]), (False, ["rt-0", "rt-0", "rt-0"])):
            with self.subTest(rotate=rotate):
                site, db = self.ready(Tokens(rotate=rotate), refresh_token="rt-0")
                for session in ("a", "b", "c"):
                    db.value(session, "SELECT quack_oauth_refresh('c')")
                self.assertEqual([fields(request)["refresh_token"] for request in site.requests], expected)

    def test_a_secret_keeps_its_storage_scope_and_other_fields(self):
        for kind, storage in (("TEMPORARY", ""), ("PERSISTENT", ""), ("PERSISTENT", "IN elsewhere")):
            for function in ("login", "refresh", "device_login", "acquire", "logout"):
                with self.subTest(kind=kind, storage=storage, function=function):
                    site, db = self.site(), self.database(stderr=subprocess.DEVNULL)
                    db.sql("admin", "!storage elsewhere")
                    self.secret(db, site, kind=kind, storage=storage, scope="s3://a", audience="b",
                                refresh_token="rt-0", device_authorization_endpoint=f"{site.url}/device")
                    before = self.described(db)
                    self.assertEqual(before[0][1], "elsewhere" if storage else
                                     "memory" if kind == "TEMPORARY" else "local_file")
                    db.value("client", f"SELECT quack_oauth_{function}('c')")
                    self.assertEqual(self.described(db), before)

    def test_a_persistent_secret_keeps_the_new_tokens(self):
        home, site = self.directory(), self.site()
        db = Statements(home=home)
        self.secret(db, site, kind="PERSISTENT", refresh_token="rt-0")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        db.close()
        db = self.database(home=home)
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.assertEqual([fields(request)["refresh_token"] for request in site.requests], ["rt-0", "rt-1"])

    def during(self, function, change, kind="", **values):
        """Runs the function; `change(db, site)` happens while the site is asked. Answer of the function, site, db."""
        go, site, db = self.gated(kind=kind, scope="a b", audience="x", refresh_token="rt-0", **values)
        db.sql("client", f"!start SELECT {function}('c')")
        site.wait_for_request()
        change(db, site)
        go.set()
        return db._run("client", "!wait"), site, db

    def test_other_fields_that_change_during_the_request_stay_changed(self):
        for function in ("quack_oauth_login", "quack_oauth_refresh"):
            for kind in ("TEMPORARY", "PERSISTENT"):
                with self.subTest(function=function, kind=kind):
                    (answer, _), site, db = self.during(function, lambda db, site: self.secret(
                        db, site, kind=kind, scope="a b", audience="y", client_secret="new", refresh_token="rt-0"),
                                                        kind=kind)
                    self.assertEqual(answer, "ok")
                    self.assertIn("audience=y", self.described(db)[0][3])
                    self.assertEqual(db.value("other", "SELECT quack_oauth_acquire('c')"), "at-1")
                    db.value("other", "SELECT quack_oauth_login('c')")
                    self.assertEqual(site.requests[-1].headers["authorization"],
                                     "Basic " + base64.b64encode(b"app:new").decode())

    def test_a_secret_with_another_login_is_not_overwritten(self):
        changes = {
            "client": ("another client_id", {"client_id": "other"}),
            "endpoint": ("another token_endpoint", {"token_endpoint": "https://other.test/token"}),
            "scope": ("another scope", {"scope": "c"}),
            "user": ("another login", {"refresh_token": "rt-other"}),
            "nobody": ("another login", {"refresh_token": None}),
        }
        for function in ("quack_oauth_login", "quack_oauth_refresh"):
            for kind in ("TEMPORARY", "PERSISTENT"):
                for name, (what, change) in changes.items():
                    if function == "quack_oauth_login" and what == "another login":
                        continue  # the client is the login
                    with self.subTest(function=function, kind=kind, change=name):
                        values = {"scope": "a b", "refresh_token": "rt-0", "access_token": "at-other",
                                  "expires_at": "2099-01-01T00:00:00Z", **change}
                        (answer, rows), site, db = self.during(
                            function, lambda db, site: self.secret(db, site, kind=kind, **values), kind=kind)
                        self.assertEqual((answer, rows[0]), ("error",
                            f"Invalid Input Error: {function}: SECRET 'c' was changed during the request and now has "
                            f"{what}: the new tokens were not stored"))
                        self.assertEqual(db.value("other", "SELECT quack_oauth_acquire('c')"), "at-other")
                        if kind == "PERSISTENT":  # and its file
                            again = self.database(home=db.home.name)
                            self.assertEqual(again.value("admin", "SELECT quack_oauth_acquire('c')"), "at-other")

    def test_a_secret_that_is_dropped_stays_dropped(self):
        for function in ("quack_oauth_login", "quack_oauth_refresh"):
            with self.subTest(function):
                (answer, rows), site, db = self.during(function, lambda db, site: db.sql("admin", "DROP SECRET c"))
                self.assertEqual((answer, rows[0]), ("error", f"Invalid Input Error: {function}: SECRET 'c' was dropped "
                                                              "during the request: the new tokens were not stored"))
                self.assertEqual(self.described(db), [])

    def test_a_replaced_secret_in_a_transaction(self):
        go, site, db = self.gated(kind="PERSISTENT", refresh_token="rt-0")
        db.sql("client", "BEGIN")
        db.sql("client", "!start SELECT quack_oauth_login('c')")
        site.wait_for_request()
        self.secret(db, site, kind="PERSISTENT", client_id="other", access_token="at-other",
                    expires_at="2099-01-01T00:00:00Z")
        go.set()
        self.assertEqual(db.error("client", "!wait"),
                         "Invalid Input Error: quack_oauth_login: SECRET 'c' was changed during the request and now has "
                         "another client_id: the new tokens were not stored")
        db.sql("client", "ROLLBACK")
        for database in (db, self.database(home=db.home.name)):
            self.assertEqual(database.value("other", "SELECT quack_oauth_acquire('c')"), "at-other")

    def test_a_secret_of_the_own_transaction(self):
        site, db = self.site(), self.database()
        db.sql("client", "BEGIN")
        self.secret(db, site, session="client")
        db.value("client", "SELECT quack_oauth_login('c')")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
        db.sql("client", "COMMIT")
        self.assertEqual(db.value("other", "SELECT quack_oauth_acquire('c')"), "at-1")
        self.assertEqual(len(site.requests), 1)

    def test_several_calls_in_one_statement(self):
        site, db = self.ready(refresh_token="rt-0")
        db.sql("client", "SELECT quack_oauth_refresh(name) FROM (VALUES ('c'), ('c'), ('c')) t(name)")
        self.assertEqual([fields(request)["refresh_token"] for request in site.requests], ["rt-0", "rt-1", "rt-2"])


class LoginTests(TokenRequestCase):
    def failed(self, url, reason):
        return (f"IO Error: quack_oauth_login: token endpoint '{url}/token' did not return a valid response: {reason}")

    def test_a_failure_names_its_reason(self):
        gave_none = "the site gave no usable answer to the token request "
        cases = {
            "OAuth error": (lambda reply, request: reply.send(401, {"error": "invalid_client", "error_description":
                                                                    "who\x1b[2J is s3cret-of-app\r\nX"}),
                            "the site refused the token request (invalid_client: who [2J is *** X)", 1),
            "404": (lambda reply, request: reply.send(404, body=b"<html>at-secret</html>"),
                    "the site refused the token request (HTTP 404)", 1),
            "302": (lambda reply, request: reply.send(302, {"access_token": "at"}, [("Location", "/elsewhere")]),
                    gave_none + "(HTTP 302); try again later", 1),
            "500": (lambda reply, request: reply.send(500, {"access_token": "at"}),
                    gave_none + "(HTTP 500); try again later", 2),
            "HTML": (lambda reply, request: reply.send(200, body=b"<html></html>"),
                     gave_none + "(it is not a JSON object); try again later", 1),
            "no token": (lambda reply, request: reply.send(200, {}),
                         gave_none + "(it has no access_token); try again later", 1),
            "another type": (lambda reply, request: reply.send(200, {"access_token": "at", "token_type": "mac"}),
                             gave_none + "(its token_type is not Bearer); try again later", 1),
            "a field twice": (lambda reply, request: reply.send(200, body=b'{"access_token":"a","access_token":"b"}'),
                              gave_none + "(it is not a JSON object); try again later", 1),
        }
        for name, (answer, reason, sent) in cases.items():
            with self.subTest(name):
                site, db = self.ready(answer, client_secret="s3cret-of-app", access_token="at-old",
                                      expires_at="2099-01-01T00:00:00Z")
                self.assertEqual(db.error("client", "SELECT quack_oauth_login('c')"), self.failed(site.url, reason))
                self.assertEqual(len(site.requests), sent)
                self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-old")

    def test_a_site_that_is_not_there(self):
        db, (url, held) = self.database(), closed_port()
        self.addCleanup(held.close)
        self.secret(db, url)
        self.assertRegex(db.error("client", "SELECT quack_oauth_login('c')"),
                         "^" + re.escape(self.failed(url, "the site gave no usable answer to the token request (")) +
                         r"[^()]+\); try again later$")

    def test_the_values_of_a_query_are_not_in_the_text(self):
        site, db = self.site(lambda reply, request: reply.send(404, {})), self.database()
        self.secret(db, site, token_endpoint=f"{site.url}/token?key=hidden")
        self.assertIn("/token?key=redacted' did not", db.error("client", "SELECT quack_oauth_login('c')"))

    def test_an_address_that_cannot_be_used(self):
        db = self.database()
        self.secret(db, "https://localhost:443abc")
        self.assertRegex(db.error("client", "SELECT quack_oauth_login('c')"),
                         "^Invalid Input Error: quack_oauth: a configured address cannot be used: ")

    def test_Ctrl_C_ends_it_at_once(self):
        for name, answer in {"silent": lambda reply, request: reply.silence(),
                             "pause": lambda reply, request: reply.send(500, {})}.items():
            with self.subTest(name):
                site, db = self.ready(answer)
                db.sql("client", "!start SELECT quack_oauth_login('c')")
                site.wait_for_request()
                time.sleep(0.2)
                started = time.monotonic()
                db.sql("client", "!interrupt")
                self.assertEqual(db.error("client", "!wait"), "INTERRUPT Error: Interrupted!")
                self.assertLess(time.monotonic() - started, 0.5)

    def test_one_byte_at_a_time_ends_after_20_s(self):
        site, db = self.ready(lambda reply, request: reply.trickle({"access_token": "at"}))
        started = time.monotonic()
        self.assertEqual(db.error("client", "SELECT quack_oauth_login('c')"),
                         self.failed(site.url, "no time left for the token request at the site (no answer in time)"))
        self.assertLess(time.monotonic() - started, 22)

    def test_Retry_After(self):
        site, db = self.site(), self.database()
        good = Tokens()
        site.answer = lambda reply, request: (good(reply, request) if len(site.requests) > 1 else
                                              reply.send(429, {}, [("Retry-After", "2")]))
        self.secret(db, site)
        db.value("client", "SELECT quack_oauth_login('c')")
        first, second = site.requests
        self.assertAlmostEqual(second.at - first.at, 2, delta=0.4)

        site, db = self.ready(lambda reply, request: reply.send(429, {}, [("Retry-After", "60")]))
        started = time.monotonic()
        self.assertEqual(db.error("client", "SELECT quack_oauth_login('c')"),
                         self.failed(site.url, "the site gave no usable answer to the token request (HTTP 429); try "
                                               "again later (it asked to wait 60 s)"))
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(len(site.requests), 1)

    def test_a_token_without_an_end_counts_for_30_minutes(self):
        site, db = self.ready(Tokens(expires_in=None))
        self.assert_in_seconds(db.value("client", "SELECT quack_oauth_login('c')"), 1800)
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
        self.assertEqual(len(site.requests), 1)

    def test_certificates(self):
        tls = certificate(self.directory())
        site = self.site(tls=tls)
        for env, reason in (({"SSL_CERT_FILE": tls[0]}, None),
                            ({"SSL_CERT_FILE": "/nowhere"}, "the file that SSL_CERT_FILE names cannot be read"),
                            ({"SSL_CERT_FILE": ""}, "the site gave no usable answer")):
            with self.subTest(env):
                db = self.database(env=env)
                self.secret(db, site)
                if reason:
                    self.assertIn(self.failed(site.url, reason), db.error("client", "SELECT quack_oauth_login('c')"))
                else:
                    db.value("client", "SELECT quack_oauth_login('c')")
        self.assertEqual(len(site.requests), 1)


class RefreshTests(TokenRequestCase):
    LOST = "the answer of the site to the refresh was lost (%s), so the refresh token may be used up: a new login is needed"

    def failed(self, site, reason, function="quack_oauth_refresh"):
        return f"IO Error: {function}: token endpoint '{site.url}/token' did not return a valid response: {reason}"

    def sent(self, site):
        return [fields(request).get("refresh_token") for request in site.requests]

    def test_a_lost_answer_is_not_asked_for_again(self):
        good = Tokens()
        for name, spoil in {"dropped": lambda reply, request: reply.drop(),
                            "cut off": lambda reply, request: reply.cut(good.document(request)),
                            "502": lambda reply, request: reply.send(502, {}),
                            "504": lambda reply, request: reply.send(504, {}),
                            "500 with tokens": lambda reply, request: reply.send(500, good.document(request)),
                            }.items():
            with self.subTest(name):
                site, db = self.ready(spoil, client_secret=None, refresh_token="rt-0")
                error = db.error("client", "SELECT quack_oauth_refresh('c')")
                self.assertRegex(error, "^" + re.escape(self.failed(site, self.LOST)).replace("%s", ".+") + "$")
                self.assertEqual(self.sent(site), ["rt-0"])
                # nor by a function that only needs a token
                self.assertEqual(db.error("client", "SELECT quack_oauth_acquire('c')"), self.failed(
                    site, "the last refresh token for the site has been used up or refused: a new login is needed",
                    "quack_oauth_acquire"))
                self.assertEqual(self.sent(site), ["rt-0"])
                # but if the user asks for just that
                site.answer = good
                db.value("client", "SELECT quack_oauth_refresh('c')")
                self.assertEqual(self.sent(site), ["rt-0", "rt-0"])

    def test_a_site_that_did_not_act_is_asked_again_by_the_next_call(self):
        for why, answer in {"HTTP 503": lambda reply, request: reply.send(503, {}),
                            "it is not a JSON object": lambda reply, request: reply.send(200, body=b"<html>"),
                            }.items():
            with self.subTest(why):
                site, db = self.ready(answer, client_secret=None, refresh_token="rt-0")
                self.assertEqual(db.error("client", "SELECT quack_oauth_acquire('c')"), self.failed(
                    site, f"the site gave no usable answer to the refresh ({why}); try again later",
                    "quack_oauth_acquire"))
                self.assertEqual(self.sent(site), ["rt-0"])
                site.answer = Tokens()
                self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
                self.assertEqual(self.sent(site), ["rt-0", "rt-0"])

    def test_a_request_that_did_not_arrive_is_sent_again(self):
        db, (url, held) = self.database(), closed_port()
        self.secret(db, url, refresh_token="rt-0")
        db.sql("client", "!start SELECT quack_oauth_refresh('c')")
        time.sleep(0.4)
        held.close()
        site = self.site(port=int(url.rsplit(":", 1)[1]))
        db.sql("client", "!wait")
        self.assertEqual(self.sent(site), ["rt-0"])

    def test_Retry_After(self):
        good, seen = Tokens(), []

        def busy_once(reply, request):
            seen.append(request)
            good(reply, request) if len(seen) > 1 else reply.send(429, {}, [("Retry-After", "2")])
        site, db = self.ready(busy_once, refresh_token="rt-0")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.assertAlmostEqual(site.requests[1].at - site.requests[0].at, 2, delta=0.4)

        site, db = self.ready(lambda reply, request: reply.send(429, {}, [("Retry-After", "60")]), refresh_token="rt-0")
        started = time.monotonic()
        self.assertEqual(db.error("client", "SELECT quack_oauth_refresh('c')"), self.failed(
            site, "no time left for the refresh at the site (the site asked for a pause that is longer than the "
                  "time left) (it asked to wait 60 s)"))
        self.assertLess(time.monotonic() - started, 1)

    def test_Ctrl_C_waits_for_the_answer_and_keeps_it(self):
        go, site, db = self.gated(refresh_token="rt-0")
        db.sql("client", "!start SELECT quack_oauth_refresh('c')")
        site.wait_for_request()
        db.sql("client", "!interrupt")
        time.sleep(0.5)
        go.set()
        db._run("client", "!wait")  # whether DuckDB still reports the interrupt does not matter
        self.assertEqual(db.value("other", "SELECT quack_oauth_acquire('c')"), "at-1")
        db.value("other", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(self.sent(site), ["rt-0", "rt-1"])

    def test_sessions_share_one_request(self):
        for rotate in (True, False):
            for functions in (("refresh",) * 4, ("acquire",) * 4, ("refresh", "acquire", "refresh", "acquire")):
                with self.subTest(rotate=rotate, functions=functions):
                    go, site, db = self.gated(Tokens(rotate=rotate), refresh_token="rt-0")
                    for number, function in enumerate(functions):
                        db.sql(f"s{number}", f"!start SELECT quack_oauth_{function}('c')")
                    site.wait_for_request()
                    time.sleep(0.3)
                    go.set()
                    results = {(function, db.value(f"s{number}", "!wait"))
                               for number, function in enumerate(functions)}
                    self.assertEqual(len(results), len(set(functions)))
                    self.assertEqual(self.sent(site), ["rt-0"])
                    self.assertEqual(db.value("other", "SELECT quack_oauth_acquire('c')"), "at-1")

    def test_sessions_share_a_failure(self):
        go, site, db = self.gated(lambda reply, request: reply.send(400, {"error": "invalid_grant"}),
                                  refresh_token="rt-0")
        for number in range(3):
            db.sql(f"s{number}", "!start SELECT quack_oauth_refresh('c')")
        site.wait_for_request()
        time.sleep(0.3)
        go.set()
        errors = {db.error(f"s{number}", "!wait") for number in range(3)}
        self.assertEqual(errors, {self.failed(
            site, "the site refused the refresh (invalid_grant): a new login is needed")})
        self.assertEqual(self.sent(site), ["rt-0"])

    def test_a_waiting_session_can_be_stopped(self):
        go, site, db = self.gated(refresh_token="rt-0")
        db.sql("first", "!start SELECT quack_oauth_refresh('c')")
        site.wait_for_request()
        db.sql("second", "!start SELECT quack_oauth_refresh('c')")
        time.sleep(0.3)
        db.sql("second", "!interrupt")
        started = time.monotonic()
        self.assertEqual(db.error("second", "!wait"), "INTERRUPT Error: Interrupted!")
        self.assertLess(time.monotonic() - started, 0.5)
        go.set()
        db.sql("first", "!wait")
        self.assertEqual(self.sent(site), ["rt-0"])

    def test_two_secrets_with_the_same_login(self):
        site, db = self.ready(refresh_token="rt-0")
        self.secret(db, site, name="d", refresh_token="rt-0")
        db.value("a", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(db.value("b", "SELECT quack_oauth_acquire('d')"), "at-1")
        self.assertEqual(self.sent(site), ["rt-0"])
        db.value("b", "SELECT quack_oauth_refresh('d')")
        self.assertEqual(self.sent(site), ["rt-0", "rt-1"])

    def test_after_a_rollback_the_old_refresh_token_is_not_sent(self):
        site, db = self.ready(refresh_token="rt-0")
        db.sql("client", "BEGIN")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        db.sql("client", "ROLLBACK")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(self.sent(site), ["rt-0", "rt-1"])

    def test_a_secret_created_again_with_the_old_refresh_token(self):
        site, db = self.ready(refresh_token="rt-0")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.secret(db, site, refresh_token="rt-0")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
        self.assertEqual(self.sent(site), ["rt-0"])

    def test_tokens_that_cannot_be_stored_are_kept_until_they_can(self):
        site, db = self.ready(kind="PERSISTENT", refresh_token="rt-0")
        files = next(Path(db.home.name).rglob("stored_secrets"))
        self.addCleanup(files.chmod, 0o700)
        files.chmod(0o500)
        self.assertRegex(db.error("client", "SELECT quack_oauth_refresh('c')"),
                         r"^IO Error: quack_oauth_refresh: the site replaced the refresh token, but SECRET 'c' could "
                         r"not be updated \(.+\)\. Run the function again when the cause is gone, before DuckDB is "
                         r"closed; otherwise the login must be repeated$")
        files.chmod(0o700)
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(self.sent(site), ["rt-0"])
        again = self.database(home=db.home.name)
        self.assertEqual(again.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")

    def test_a_login_that_cannot_be_stored(self):
        site, db = self.ready(kind="PERSISTENT")
        files = next(Path(db.home.name).rglob("stored_secrets"))
        self.addCleanup(files.chmod, 0o700)
        files.chmod(0o500)
        self.assertRegex(db.error("client", "SELECT quack_oauth_login('c')"),
                         r"^IO Error: quack_oauth_login: SECRET 'c' could not be updated with the new tokens \(.+\)$")

    def test_a_token_without_an_end_counts_for_30_minutes(self):
        site, db = self.ready(Tokens(expires_in=None), refresh_token="rt-0")
        self.assert_in_seconds(db.value("client", "SELECT quack_oauth_refresh('c')"), 1800)

    def test_a_failure_leaves_the_old_tokens(self):
        site, db = self.ready(lambda reply, request: reply.drop(), refresh_token="rt-0", access_token="at-old",
                              expires_at="2099-01-01T00:00:00Z")
        db.error("client", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-old")


class AcquireTests(TokenRequestCase):
    INVALID = staticmethod(lambda reply, request: reply.send(400, {"error": "invalid_grant"}))

    def by_grant(self, **answers):
        """Answers by grant type: refresh_token, client_credentials; Tokens() for the rest."""
        good = Tokens()
        return lambda reply, request: answers.get(fields(request).get("grant_type"), good)(reply, request)

    def grants(self, site):
        return [fields(request).get("grant_type", request.path) for request in site.requests]

    def test_a_refused_refresh_token_does_not_end_it(self):
        for name, refuse in {"invalid_grant": self.INVALID, "lost": lambda reply, request: reply.drop(),
                             "HTTP 404": lambda reply, request: reply.send(404, {})}.items():
            with self.subTest(name):
                site, db = self.ready(self.by_grant(refresh_token=refuse), refresh_token="rt-0")
                self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
                self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
                self.assertEqual(self.grants(site), ["refresh_token", "client_credentials"])

    def test_a_refused_refresh_token_is_not_sent_each_time(self):
        site, db = self.site(self.by_grant(refresh_token=self.INVALID)), self.database()
        site.answer = self.by_grant(refresh_token=self.INVALID, client_credentials=Tokens(expires_in=5))
        self.secret(db, site, refresh_token="rt-0")
        for _ in range(3):
            db.value("client", "SELECT quack_oauth_acquire('c')")
        self.assertEqual(self.grants(site), ["refresh_token"] + ["client_credentials"] * 3)

    def test_the_device_login_is_the_last_way(self):
        site, db = self.site(self.by_grant(refresh_token=self.INVALID)), self.database(stderr=subprocess.DEVNULL)
        self.secret(db, site, client_secret=None, refresh_token="rt-0",
                    device_authorization_endpoint=f"{site.url}/device")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")
        self.assertEqual(self.grants(site), ["refresh_token", "/device", DEVICE_GRANT])

    def test_without_another_way_it_says_what_to_do(self):
        site, db = self.ready(self.INVALID, client_secret=None, refresh_token="rt-0")
        self.assertEqual(db.error("client", "SELECT quack_oauth_acquire('c')"),
                         f"IO Error: quack_oauth_acquire: token endpoint '{site.url}/token' did not return a valid "
                         "response: the site refused the refresh (invalid_grant): a new login is needed")

    def test_a_site_in_trouble_is_not_a_reason_for_another_way(self):
        site, db = self.ready(self.by_grant(refresh_token=lambda reply, request: reply.send(503, {})),
                              refresh_token="rt-0")
        self.assertIn("(HTTP 503); try again later", db.error("client", "SELECT quack_oauth_acquire('c')"))
        self.assertEqual(self.grants(site), ["refresh_token"])

    def test_logout_ends_the_login(self):
        site, db = self.ready(refresh_token="rt-0")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(db.value("client", "SELECT quack_oauth_logout('c')"), "true")
        self.assertIn("has no `refresh_token`", db.error("client", "SELECT quack_oauth_refresh('c')"))
        # what the old refresh token was exchanged for is forgotten, too
        self.secret(db, site, client_secret=None, refresh_token="rt-0")
        self.assertIn("a new login is needed", db.error("client", "SELECT quack_oauth_acquire('c')"))
        self.assertIn("a new login is needed", db.error("client", "SELECT quack_oauth_refresh('c')"))
        self.assertEqual(self.grants(site), ["refresh_token"])

    def test_logout_during_a_refresh(self):
        go, site, db = self.gated(client_secret=None, refresh_token="rt-0")
        db.sql("client", "!start SELECT quack_oauth_refresh('c')")
        site.wait_for_request()
        db.sql("other", "SELECT quack_oauth_logout('c')")
        go.set()
        self.assertEqual(db.error("client", "!wait"),
                         "Invalid Input Error: quack_oauth_refresh: SECRET 'c' was changed during the request and now "
                         "has another login: the new tokens were not stored")
        self.assertIn("unconfigured", db.error("client", "SELECT quack_oauth_acquire('c')"))
        self.assertEqual(len(site.requests), 1)


class DeviceTests(TokenRequestCase):
    def device(self, *polls, start=None, **values):
        """A site whose polls are answered in this order, and then with tokens; a database; the file of its stderr."""
        good, polls = Tokens(), list(polls)

        def answer(reply, request):
            if request.path == "/device":
                reply.send(200, {"device_code": "device-code-1", "user_code": "ABCD-EFGH", "interval": 1,
                                 "verification_uri": "https://a.test/go", "expires_in": 60, **(start or {})})
            elif polls:
                polls.pop(0)(reply, request)
            else:
                good(reply, request)
        notice = open(f"{self.directory()}/stderr", "w+")
        self.addCleanup(notice.close)
        site, db = self.site(answer), self.database(stderr=notice)
        self.secret(db, site, **{"client_secret": None, "device_authorization_endpoint": f"{site.url}/device",
                                 **values})
        return site, db, notice

    @staticmethod
    def says(status, code):
        return lambda reply, request: reply.send(status, {"error": code})

    def assert_pauses(self, site, *seconds):
        times = [request.at for request in site.requests]
        for number, (pause, expected) in enumerate(zip((b - a for a, b in zip(times, times[1:])), seconds, strict=True)):
            self.assertAlmostEqual(pause, expected, delta=0.5, msg=f"pause {number}")

    def test_pending_with_any_status(self):
        site, db, notice = self.device(*(self.says(status, "authorization_pending") for status in (400, 428, 403, 200)))
        self.assert_in_seconds(db.value("client", "SELECT quack_oauth_device_login('c')"), 3600)
        self.assert_pauses(site, 1, 1, 1, 1, 1)
        notice.seek(0)
        self.assertEqual(notice.read(), "[quack_oauth_device_login] visit https://a.test/go and enter code: ABCD-EFGH\n")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-1")

    def test_slow_down_with_429(self):
        site, db, _ = self.device(self.says(429, "slow_down"))
        db.value("client", "SELECT quack_oauth_device_login('c')")
        self.assert_pauses(site, 1, 6)

    def test_trouble_does_not_end_the_login(self):
        drop = lambda reply, request: reply.drop()
        site, db, _ = self.device(drop, drop, lambda reply, request: reply.send(503, {}),
                                  self.says(400, "authorization_pending"),
                                  lambda reply, request: reply.send(500, body=b"<html>"))
        db.value("client", "SELECT quack_oauth_device_login('c')")
        # the first poll uses the connection of the device request: one that ends is tried on a new one at once
        self.assert_pauses(site, 1, 0, 2, 4, 1, 2)

    def test_the_end_without_tokens(self):
        prefix = "IO Error: quack_oauth_device_login: "
        failed = "token endpoint '%s/token' did not return a valid response: "
        cases = {
            "denied": (self.says(400, "access_denied"), "user denied the authorization request"),
            "expired": (self.says(400, "expired_token"),
                        "device_code expired before the user completed the authorization flow"),
            "refused": (self.says(401, "invalid_client"),
                        failed + "the site refused the token request (invalid_client)"),
            "404": (lambda reply, request: reply.send(404, {}), failed + "the site refused the token request (HTTP 404)"),
            "no tokens": (lambda reply, request: reply.send(200, {}),
                          failed + "the site gave no usable answer to the token request (it has no access_token); try "
                                   "again later"),
        }
        for name, (answer, text) in cases.items():
            with self.subTest(name):
                site, db, _ = self.device(answer, access_token="at-old", expires_at="2099-01-01T00:00:00Z")
                self.assertEqual(db.error("client", "SELECT quack_oauth_device_login('c')"),
                                 prefix + (text % site.url if "%s" in text else text))
                self.assertEqual(len(site.requests), 2)
                self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-old")

    def test_the_code_expires(self):
        site, db, _ = self.device(*[self.says(400, "authorization_pending")] * 9, start={"expires_in": 2})
        started = time.monotonic()
        self.assertEqual(db.error("client", "SELECT quack_oauth_device_login('c')"),
                         "IO Error: quack_oauth_device_login: polling timed out before user authorized")
        self.assertAlmostEqual(time.monotonic() - started, 2, delta=0.5)

    def test_no_device_code(self):
        prefix = "IO Error: quack_oauth_device_login: device_authorization_endpoint '%s/device' did not return a valid response: "
        for answer, reason in ((self.says(400, "invalid_scope"), "invalid_scope"),
                               (lambda reply, request: reply.send(404, body=b"x"), "HTTP 404"),
                               (lambda reply, request: reply.send(200, {}),
                                "it has no device_code, user_code or verification_uri")):
            with self.subTest(reason):
                site, db = self.site(answer), self.database()
                self.secret(db, site, device_authorization_endpoint=f"{site.url}/device")
                self.assertEqual(db.error("client", "SELECT quack_oauth_device_login('c')"), prefix % site.url + reason)

    def test_Ctrl_C(self):
        for name, start, answers, wait in (("pause", {"interval": 50}, (), 0.3),
                                           ("poll", {}, (lambda reply, request: reply.silence(),), 1.5)):
            with self.subTest(name):
                site, db, _ = self.device(*answers, start=start)
                db.sql("client", "!start SELECT quack_oauth_device_login('c')")
                site.wait_for_request()
                time.sleep(wait)
                self.assertEqual(len(site.requests), 1 + len(answers))
                started = time.monotonic()
                db.sql("client", "!interrupt")
                self.assertEqual(db.error("client", "!wait"), "INTERRUPT Error: Interrupted!")
                self.assertLess(time.monotonic() - started, 0.5)

    def test_control_characters_do_not_reach_the_terminal(self):
        site, db, notice = self.device(start={"user_code": "A\x1b[2J\nB\x9b", "verification_uri": "https://a.test/\r\x07"})
        db.value("client", "SELECT quack_oauth_device_login('c')")
        notice.seek(0)
        self.assertEqual(notice.read(), "[quack_oauth_device_login] visit https://a.test/ and enter code: A[2JB\n")

    def test_the_new_login_replaces_the_old_one(self):
        site, db, _ = self.device(refresh_token="rt-old")
        db.value("client", "SELECT quack_oauth_device_login('c')")
        db.value("client", "SELECT quack_oauth_refresh('c')")
        self.assertEqual(fields(site.requests[-1])["refresh_token"], "rt-1")
        site, db, _ = self.device(lambda reply, request: reply.send(200, {"access_token": "at"}), refresh_token="rt-old")
        db.value("client", "SELECT quack_oauth_device_login('c')")
        self.assertIn("has no `refresh_token`", db.error("client", "SELECT quack_oauth_refresh('c')"))

    def test_a_secret_with_another_login_is_not_overwritten(self):
        site, db, _ = self.device()
        db.sql("client", "!start SELECT quack_oauth_device_login('c')")
        site.wait_for_request()
        self.secret(db, site, client_id="other", access_token="at-other", expires_at="2099-01-01T00:00:00Z")
        self.assertEqual(db.error("client", "!wait"),
                         "Invalid Input Error: quack_oauth_device_login: SECRET 'c' was changed during the request and "
                         "now has another client_id: the new tokens were not stored")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at-other")


class AllFunctionsTests(TokenRequestCase):
    FUNCTIONS = ("login", "refresh", "device_login", "acquire")

    def full(self, answer=None, **options):
        site, db = self.site(answer), self.database(stderr=subprocess.DEVNULL, **options)
        self.secret(db, site, client_secret="secret-of-client", refresh_token="refresh-token-0",
                    device_authorization_endpoint=f"{site.url}/device")
        return site, db

    def test_no_external_access_no_request(self):
        site, db = self.full()
        db.sql("admin", "SET enable_external_access = false")
        for function in self.FUNCTIONS:
            with self.subTest(function):
                self.assertEqual(db.error("client", f"SELECT quack_oauth_{function}('c')"),
                                 "Permission Error: quack_oauth: 127.0.0.1 cannot be reached: enable_external_access "
                                 "is false in this session")
        self.assertEqual(site.requests, [])
        self.assertEqual(db.value("client", "SELECT quack_oauth_logout('c')"), "true")

    def test_no_external_access_with_a_token(self):
        site, db = self.ready(access_token="at", expires_at="2099-01-01T00:00:00Z")
        db.sql("admin", "SET enable_external_access = false")
        self.assertEqual(db.value("client", "SELECT quack_oauth_acquire('c')"), "at")

    def test_EXPLAIN_and_PREPARE_send_nothing(self):
        site, db = self.full()
        for number, function in enumerate(self.FUNCTIONS):
            db.sql("client", f"EXPLAIN SELECT quack_oauth_{function}('c')")
            db.sql("client", f"PREPARE p{number} AS SELECT quack_oauth_{function}('c')")
        self.assertEqual(site.requests, [])

    def test_no_secret_in_a_log_or_an_error(self):
        hidden = ["secret-of-client", base64.b64encode(b"app:secret-of-client").decode(), "refresh-token-0",
                  "device-code-of-user", "access-token-1", "refresh-token-1"]

        def answer(reply, request):
            if request.path == "/device" and answer.good:
                reply.send(200, {"device_code": "device-code-of-user", "user_code": "U", "interval": 1,
                                 "verification_uri": "https://a.test", "expires_in": 60})
            elif answer.good:
                reply.send(200, {"access_token": "access-token-1", "refresh_token": "refresh-token-1"})
            else:  # says everything it got
                got = " ".join([request.body, request.headers.get("authorization", "")])
                reply.send(400, {"error": "invalid_request", "error_description": got, "error_uri": got})
        texts = []
        for answer.good in (False, True):
            for function in self.FUNCTIONS:
                site, db = self.full(answer)
                db.sql("admin", "CALL enable_logging(level = 'trace')")
                kind, rows = db._run("client", f"SELECT quack_oauth_{function}('c') IS NOT NULL")
                self.assertEqual(kind, "ok" if answer.good else "error", rows)
                self.assertGreater(len(site.requests), 0)
                texts += rows
                log = db.sql("admin", "SELECT type, message FROM duckdb_logs")
                self.assertTrue([row for row in log if row[0] == "HTTP"], function)
                texts += ["|".join(row) for row in log]
        for text in texts:
            for one in hidden:
                self.assertNotIn(one, text)


if __name__ == "__main__":
    unittest.main()
