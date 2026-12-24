"""What the requests of a token check look like, when they stop and who waits for them, seen from SQL.

Run: python3 -m unittest discover -s test/security -v
"""

import base64
import json
import re
import tempfile
import time
import unittest

from idp_site import certificate, Site
import test_check_hardening
from test_check_hardening import SigningKey, Statements
from test_failed_requests import AUDIENCE, configure, decide, ISSUER, MODES


class RequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert test_check_hardening.DRIVER.is_file(), "Build native security driver first"
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.key = SigningKey(cls.work.name, "key-1")
        cls.jwt = cls.key.token(iss=ISSUER, aud=AUDIENCE, sub="u", exp=int(time.time()) + 3600)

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

    def test_one_repeat_after_a_second(self):
        good, once = self.good, {
            "500": lambda reply: reply.send(500, {}),
            "503": lambda reply: reply.send(503, {}),
            "dropped": lambda reply: reply.drop(),
        }
        for mode in MODES:
            for name, fail in once.items():
                with self.subTest(mode=mode, first=name):
                    site, db = self.ready(mode, lambda reply, request: good(reply, request) if len(site.requests) > 1
                                          else fail(reply))
                    self.assertEqual(decide(db, self.token(mode)), ("true", "ok"))
                    first, second = site.requests
                    self.assertAlmostEqual(second.at - first.at, 1, delta=0.4)
                    self.assertEqual((first.method, first.path, first.body), (second.method, second.path, second.body))

    def test_no_repeat_after_an_answer_that_stays(self):
        for status in (302, 400, 401, 403, 404):
            with self.subTest(status):
                site, db = self.ready("introspect", lambda reply, request: reply.send(status, {}))
                self.assertEqual(decide(db, "opaque-1")[0], "false")
                self.assertEqual(len(site.requests), 1)

    # --- Who is held up -----------------------------------------------------------------------------------------

    def test_a_request_and_its_pause_hold_up_nobody_else(self):
        """No request and no pause with the lock of the database held."""
        for name, bad in {"silent": lambda reply: reply.silence(), "pause": lambda reply: reply.send(500, {})}.items():
            for mode in MODES:
                with self.subTest(mode=mode, site=name):
                    slow = {"on": False}
                    site, db = self.ready(mode, lambda reply, request: bad(reply) if slow["on"]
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
