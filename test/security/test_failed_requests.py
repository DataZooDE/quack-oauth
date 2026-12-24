"""A request that fails never lets anybody in and is never stored as a decision (docs/design/datazoo-http-move.md, 4).

Every way in which a request can fail, for each of the four modes, against a site on localhost.
Run: python3 -m unittest discover -s test/security -v
"""

from concurrent.futures import ThreadPoolExecutor
import json
import tempfile
import time
import unittest

from idp_site import certificate, closed_port, Site
import test_check_hardening
from test_check_hardening import SigningKey, Statements

MODES = ("jwks", "introspect", "tokeninfo", "github_check")
ISSUER, AUDIENCE = "https://a.test", "a"


def configure(db, mode, url):
    db.sql("admin", f"CREATE OR REPLACE SECRET s (TYPE quack_oauth_server, issuer '{ISSUER}', audience '{AUDIENCE}', "
                    f"jwks_uri '{url}/keys', introspection_endpoint '{url}/check', introspect_client_id 'app', "
                    "introspect_client_secret 'invented-secret')")
    db.sql("admin", "SET quack_oauth_server_secret_name = 's'")
    db.sql("admin", f"SET quack_oauth_validation_mode = '{mode}'")


def decide(db, token, connection="client"):
    """allowed, reason"""
    return tuple(db.sql(connection, "SELECT r.allowed, r.reason FROM "
                                    f"(SELECT quack_oauth_authorize_sql('{token}', '') AS r)")[0])


class FailedRequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert test_check_hardening.DRIVER.is_file(), "Build native security driver first"
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.tls = certificate(cls.work.name)
        cls.key = SigningKey(cls.work.name, "key-1")
        cls.jwt = cls.key.token(iss=ISSUER, aud=AUDIENCE, sub="u", exp=int(time.time()) + 3600)
        cls.good = {
            "jwks": {"keys": [cls.key.jwk]},
            "introspect": {"active": True, "sub": "u", "iss": ISSUER, "aud": AUDIENCE},
            "tokeninfo": {"aud": AUDIENCE, "azp": AUDIENCE, "sub": "u"},
            "github_check": {"user": {"id": 7}, "scopes": []},
        }

    def token(self, mode):
        return self.jwt if mode == "jwks" else "opaque-1"

    def failures(self):
        """name -> what the site does with a request; it always has the good answer at hand"""
        elsewhere = [("Location", "/elsewhere")]
        return {
            "302": lambda reply, good: reply.send(302, good, elsewhere),
            "307": lambda reply, good: reply.send(307, good, elsewhere),
            "204": lambda reply, good: reply.send(204, body=b""),
            "400": lambda reply, good: reply.send(400, good),
            "401": lambda reply, good: reply.send(401, good),
            "403": lambda reply, good: reply.send(403, good),
            "404": lambda reply, good: reply.send(404, good),
            "429": lambda reply, good: reply.send(429, good),
            "500": lambda reply, good: reply.send(500, good),
            "503": lambda reply, good: reply.send(503, good),
            "more than 1 MiB": lambda reply, good: reply.send(200, body=json.dumps(good).encode() + b" " * (1 << 20)),
            "cut short": lambda reply, good: reply.cut(good),
            "dropped": lambda reply, good: reply.drop(),
            "silent": lambda reply, good: reply.silence(),
            "byte by byte": lambda reply, good: reply.trickle(good),
            "empty": lambda reply, good: reply.send(200, body=b""),
            "HTML": lambda reply, good: reply.send(200, body=b"<html>maintenance</html>"),
            "a list": lambda reply, good: reply.send(200, [good]),
            "half of the JSON": lambda reply, good: reply.send(200, body=json.dumps(good).encode()[:-1]),
        }

    def run_case(self, mode, fail, tls=None):
        """None, or what is wrong."""
        state = {"works": False}

        def answer(reply, request):
            if request.path == "/elsewhere":
                state["followed"] = True
            if state["works"]:
                reply.send(200, self.good[mode])
            else:
                fail(reply, self.good[mode])

        site = Site(answer, tls)
        db = Statements(env={"QUACK_OAUTH_JWKS_MIN_REFRESH_S": "1"})
        try:
            configure(db, mode, site.url)
            started = time.monotonic()
            allowed, reason = decide(db, self.token(mode))
            took = time.monotonic() - started
            if allowed != "false" or not reason.startswith("authn:"):
                return f"let in: {allowed} {reason}"
            if took > 23:
                return f"took {took:.1f} s"
            if db.value("other", f"!authenticate session-1 {self.token(mode)}") != "false":
                return "authenticated"
            if db.value("other", "SELECT count(*) FROM quack_oauth_current_principal()") != "0":
                return "has a principal"
            if db.value("admin", "SELECT status FROM quack_oauth_diagnose() WHERE component = 'decision_cache'") != "empty":
                return "stored a decision"
            if state.get("followed"):
                return "followed a redirect"
            if tls:
                return None if not site.requests else "sent the request"
            if not site.requests:
                return "sent nothing"
            # the counter-check: only the answer was wrong
            state["works"] = True
            time.sleep(2.2)  # the budget for key fetches
            verdict = decide(db, self.token(mode), "other")
            return None if verdict == ("true", "ok") else f"after it works again: {verdict}"
        finally:
            site.close()
            db.close()

    def check_all(self, cases):
        with ThreadPoolExecutor(16) as pool:
            results = {name: pool.submit(self.run_case, *case) for name, case in cases.items()}
        for name, result in results.items():
            with self.subTest(name):
                self.assertIsNone(result.result())

    def test_no_failure_lets_anybody_in(self):
        self.check_all({f"{mode}: {name}": (mode, fail) for mode in MODES for name, fail in self.failures().items()})

    def test_a_certificate_that_is_not_trusted(self):
        self.check_all({mode: (mode, lambda reply, good: reply.send(200, good), self.tls) for mode in MODES})

    def test_nobody_listens(self):
        for mode in MODES:
            with self.subTest(mode):
                db = Statements()
                self.addCleanup(db.close)
                url, held = closed_port()
                self.addCleanup(held.close)
                configure(db, mode, url)
                self.assertEqual(decide(db, self.token(mode)), ("false", "authn:jwks_fetch_failed"))

    def test_an_answer_with_the_wrong_types(self):
        wrong = {
            "jwks": [{"keys": {}}, {"keys": [7]}, {"keys": [{**self.key.jwk, "n": 7}]}],
            "introspect": [{"active": "true", "sub": "u"}, {"active": 1, "sub": "u"}, {"sub": "u"}],
            "tokeninfo": [{"aud": [AUDIENCE]}, {}],
            "github_check": [{"user": 7}, {"user": {}}, {"user": {"id": None}}],
        }
        self.check_all({f"{mode}: {document}": (mode, lambda reply, good, document=document: reply.send(200, document))
                        for mode, documents in wrong.items() for document in documents})


if __name__ == "__main__":
    unittest.main()
