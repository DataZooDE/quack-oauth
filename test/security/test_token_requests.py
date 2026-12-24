"""How login, refresh, device login and acquire get tokens and keep them, seen from SQL, with sites on localhost.

Run: python3 -m unittest discover -s test/security -v
"""

import base64
from datetime import datetime, timezone
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import parse_qsl

from idp_site import Site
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


if __name__ == "__main__":
    unittest.main()
