"""Which configuration a token check obeys, seen from SQL with several connections of one database.

Run: python3 -m unittest discover -s test/security -v
Uses the driver of test_session_isolation.py (`statements` mode), identity providers on localhost and the openssl
command line tool. No quack server is involved.
"""

import base64
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlparse

os.environ["DATAZOO_DISABLE_TELEMETRY"] = "1"

DRIVER = Path(os.environ.get(
    "QUACK_OAUTH_SECURITY_DRIVER",
    str(Path(__file__).resolve().parents[2] / "build/release/test/quack_oauth_security_tests"),
)).resolve()


class Statements:
    """One database. `sql` returns the rows as lists of strings, `error` the text of the expected error.

    Without `home` it gets an empty one: DuckDB reads and writes the user's persistent secrets there."""

    def __init__(self, load=True, env=None, home=None, stderr=None):
        self.home = None if home else tempfile.TemporaryDirectory()
        self.process = subprocess.Popen([str(DRIVER), "statements"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=stderr, text=True,
                                        env={**os.environ, "HOME": home or self.home.name, **(env or {})})
        if load:
            self.sql("admin", "!load")

    def close(self):
        self.process.stdin.close()
        self.process.stdout.close()
        code = self.process.wait(timeout=30)
        if self.home:
            self.home.cleanup()
        if code != 0:
            raise AssertionError(f"driver ended with {code}")

    def _run(self, connection, text):
        self.process.stdin.write(f"{connection}\t{text}\n")
        self.process.stdin.flush()
        kind, *rows = self.process.stdout.readline().rstrip("\n").split("\t")
        return kind, rows

    def sql(self, connection, text):
        kind, rows = self._run(connection, text)
        if kind != "ok":
            raise AssertionError(f"{text}: {rows}")
        return [row.split("|") for row in rows]

    def value(self, connection, text):
        return self.sql(connection, text)[0][0]

    def error(self, connection, text):
        kind, rows = self._run(connection, text)
        if kind != "error":
            raise AssertionError(f"no error from {text}: {rows}")
        return rows[0]


class Provider:
    """answers: path -> function(token) giving (status, JSON), or a JSON document."""

    def __init__(self, answers):
        self.answers = answers
        self.asked = []
        self.delay = 0
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self, token):
                path = urlparse(self.path).path
                provider.asked.append(path)
                time.sleep(provider.delay)
                answer = provider.answers[path]
                status, document = answer(token) if callable(answer) else (200, answer)
                body = json.dumps(document).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.answer(parse_qs(urlparse(self.path).query).get("access_token", [""])[0])

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
                if self.headers.get("Content-Type", "").startswith("application/json"):
                    self.answer(json.loads(body)["access_token"])
                else:
                    form = parse_qs(body)
                    self.answer((form.get("token") or form.get("access_token") or [""])[0])

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class SigningKey:
    def __init__(self, directory, kid):
        self.kid = kid
        self.path = Path(directory) / f"{kid}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out",
                        str(self.path)], check=True, capture_output=True)
        modulus = subprocess.run(["openssl", "rsa", "-in", str(self.path), "-noout", "-modulus"], check=True,
                                 capture_output=True, text=True).stdout.strip().split("=")[1]
        self.jwk = {"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": b64(bytes.fromhex(modulus)),
                    "e": "AQAB"}

    def token(self, **claims):
        head = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        signed = ".".join(b64(json.dumps(part).encode()) for part in (head, claims))
        signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.path)], input=signed.encode(),
                                   check=True, capture_output=True).stdout
        return f"{signed}.{b64(signature)}"


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DRIVER.is_file(), f"Build native security driver first: {DRIVER}")

    def database(self, **options):
        db = Statements(**options)
        self.addCleanup(db.close)
        return db

    def provider(self, answers):
        provider = Provider(answers)
        self.addCleanup(provider.close)
        return provider

    def key(self, kid="key-1"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return SigningKey(directory.name, kid)

    def secret(self, db, name, **fields):
        listed = "".join(f", {field} '{value}'" for field, value in fields.items())
        db.sql("admin", f"CREATE SECRET {name} (TYPE quack_oauth_server{listed})")

    def use(self, db, secret, mode, connection="admin"):
        db.sql(connection, f"SET quack_oauth_server_secret_name = '{secret}'")
        db.sql(connection, f"SET quack_oauth_validation_mode = '{mode}'")

    # --- A decision belongs to the configuration that made it ---------------------------------------------------

    def decide(self, db, connection="client", token="opaque-1"):
        row = db.sql(connection, "SELECT r.allowed, r.subject FROM (SELECT quack_oauth_authorize_sql("
                                 f"'{token}', '') AS r)")[0]
        return row[0], row[1]

    def test_a_decision_counts_only_for_its_endpoint(self):
        idp = self.provider({"/one": {"active": True, "sub": "first"}, "/two": {"active": False}})
        db = self.database()
        self.secret(db, "one", introspection_endpoint=idp.url + "/one")
        self.secret(db, "two", introspection_endpoint=idp.url + "/two")
        self.use(db, "one", "introspect")
        self.assertEqual(self.decide(db, "client"), ("true", "first"))
        self.use(db, "two", "introspect")
        self.assertEqual(self.decide(db, "other"), ("false", ""))
        self.assertEqual(db.value("other", "!authenticate session-2 opaque-1"), "false")

    def test_a_decision_counts_only_for_its_mode(self):
        idp = self.provider({"/check": lambda token: (200, {"active": False, "user": {"id": 7}, "azp": "info"})})
        db = self.database()
        self.secret(db, "s", introspection_endpoint=idp.url + "/check", introspect_client_id="app",
                    introspect_client_secret="x")
        self.use(db, "s", "github_check")
        self.assertEqual(self.decide(db), ("true", "gh:7"))
        self.use(db, "s", "tokeninfo")
        self.assertEqual(self.decide(db), ("true", "info"))
        self.use(db, "s", "introspect")
        self.assertEqual(self.decide(db), ("false", ""))

    def test_a_decision_counts_only_for_its_issuer_audience_and_client(self):
        idp = self.provider({"/check": {"active": True, "sub": "u", "iss": "https://a.test", "aud": "a"}})
        db = self.database()
        base = {"introspection_endpoint": idp.url + "/check"}
        self.secret(db, "fits", issuer="https://a.test", audience="a", introspect_client_id="c1", **base)
        self.secret(db, "issuer", issuer="https://b.test", audience="a", introspect_client_id="c1", **base)
        self.secret(db, "audience", issuer="https://a.test", audience="b", introspect_client_id="c1", **base)
        self.secret(db, "client", issuer="https://a.test", audience="a", introspect_client_id="c2", **base)
        self.use(db, "fits", "introspect")
        self.assertEqual(self.decide(db), ("true", "u"))
        self.use(db, "issuer", "introspect")
        self.assertEqual(self.decide(db), ("false", ""))
        self.use(db, "audience", "introspect")
        self.assertEqual(self.decide(db), ("false", ""))
        asked = len(idp.asked)
        self.use(db, "client", "introspect")
        self.assertEqual(self.decide(db), ("true", "u"))
        self.assertEqual(len(idp.asked), asked + 1, "another client asks for itself")
        self.assertEqual(self.decide(db, "other"), ("true", "u"))
        self.assertEqual(len(idp.asked), asked + 1, "the same configuration is answered from the cache")

    # --- Settings that decide who gets in are settings of the database ------------------------------------------

    DATABASE_SETTINGS = {
        "quack_oauth_enabled": "true",
        "quack_oauth_validation_mode": "'introspect'",
        "quack_oauth_provider": "'google'",
        "quack_oauth_clock_skew_s": "10",
        "quack_oauth_jwks_min_refresh_s": "60",
        "quack_oauth_introspect_cache_s": "10",
        "quack_oauth_policy_default": "'allow'",
        "quack_oauth_trust_plaintext": "true",
        "quack_oauth_server_secret_name": "'mine'",
    }

    def test_settings_of_the_check_have_no_session_scope(self):
        db = self.database()
        for name, value in self.DATABASE_SETTINGS.items():
            with self.subTest(name):
                before = db.value("client", f"SELECT current_setting('{name}')")
                text = f"{name} is a global setting; use GLOBAL scope"
                self.assertIn(text, db.error("client", f"SET SESSION {name} = {value}"))
                self.assertIn(text, db.error("client", f"!prepared SET SESSION {name} = {value}"))
                self.assertIn(text, db.error("client", f"RESET SESSION {name}"))
                self.assertEqual(db.value("client", f"SELECT current_setting('{name}')"), before)
                db.sql("admin", f"SET {name} = {value}")
                self.assertEqual(db.value("client", f"SELECT current_setting('{name}')"), value.strip("'"))
                db.sql("admin", f"SET GLOBAL {name} = {value}")
                db.sql("admin", f"RESET {name}")
                self.assertEqual(db.value("client", f"SELECT current_setting('{name}')"), before)

    def policy_check(self, db):
        """An authenticated session whose policy has no rule for the statement."""
        idp = self.provider({"/check": {"active": True, "sub": "u"}})
        db.sql("admin", "CREATE TABLE rules (priority INTEGER, subject VARCHAR, any_scope VARCHAR[], "
                        "actions VARCHAR[], allow BOOLEAN)")
        self.secret(db, "s", introspection_endpoint=idp.url + "/check", policy_table="main.rules")
        self.use(db, "s", "introspect")
        self.assertEqual(db.value("client", "!authenticate session-1 opaque-1"), "true")
        return "SELECT quack_oauth_check_authorization('session-1', 'DROP TABLE rules')"

    def test_a_session_cannot_loosen_its_own_policy(self):
        db = self.database()
        check = self.policy_check(db)
        self.assertEqual(db.value("client", check), "false")
        db._run("client", "SET SESSION quack_oauth_policy_default = 'allow'")
        self.assertEqual(db.value("client", check), "false")
        db.sql("admin", "SET quack_oauth_policy_default = 'allow'")
        self.assertEqual(db.value("client", check), "true")

    def test_a_locked_configuration_keeps_the_settings(self):
        db = self.database()
        db.sql("admin", "SET GLOBAL lock_configuration = true")
        for name, value in self.DATABASE_SETTINGS.items():
            for statement in (f"SET {name} = {value}", f"SET GLOBAL {name} = {value}", f"RESET GLOBAL {name}"):
                with self.subTest(statement):
                    self.assertIn("configuration has been locked", db.error("client", statement))

    def test_a_session_value_from_before_the_load_does_not_count(self):
        db = self.database(load=False)
        db._run("client", "SET SESSION quack_oauth_policy_default = 'allow'")  # DuckDB 2.0 refuses the unknown name
        db._run("client", "SET VARIABLE quack_oauth_policy_default = 'allow'")
        db.sql("admin", "!load")
        self.assertEqual(db.value("client", self.policy_check(db)), "false")

    # --- Claims -------------------------------------------------------------------------------------------------

    def jwt_database(self, key, env=None, **fields):
        idp = self.provider({"/keys": {"keys": [key.jwk]}})
        db = self.database(env=env)
        self.secret(db, "s", jwks_uri=idp.url + "/keys", **fields)
        self.use(db, "s", "jwks")
        return db, idp

    def reason(self, db, token, connection="client"):
        return db.value(connection, f"SELECT quack_oauth_authorize_sql('{token}', '').reason")

    def test_a_jwt_without_expiry_is_refused(self):
        key = self.key()
        db, _ = self.jwt_database(key, issuer="https://a.test", audience="a")
        now = int(time.time())
        claims = {"iss": "https://a.test", "aud": "a", "sub": "u"}
        self.assertEqual(self.reason(db, key.token(exp=now + 600, **claims)), "ok")
        self.assertEqual(self.reason(db, key.token(**claims)), "authn:no_expiry")

    def test_introspection_refuses_an_expiry_in_the_past(self):
        now = int(time.time())
        ends = {"past": now - 600, "text": str(now - 600), "skew": now - 30, "future": now + 600}
        idp = self.provider({"/check": lambda token: (200, {"active": True, "sub": token, **(
            {"exp": ends[token]} if token in ends else {})})})
        db = self.database()
        self.secret(db, "s", introspection_endpoint=idp.url + "/check")
        self.use(db, "s", "introspect")
        self.assertEqual({t: self.reason(db, t) for t in ("past", "text", "skew", "future", "none")},
                         {"past": "authn:expired", "text": "authn:expired", "skew": "ok", "future": "ok", "none": "ok"})

    def test_diagnose_warns_about_checks_that_are_off(self):
        idp = self.provider({"/check": {"active": False}})
        db = self.database()
        row = "SELECT status, detail FROM quack_oauth_diagnose() WHERE component = 'token_checks'"
        self.assertEqual(db.sql("client", row)[0][0], "unconfigured")
        self.secret(db, "open", introspection_endpoint=idp.url + "/check", jwks_uri=idp.url + "/check")
        self.secret(db, "bound", introspection_endpoint=idp.url + "/check", jwks_uri=idp.url + "/check",
                    issuer="https://a.test", audience="a")
        for secret, mode, expected in (
                ("open", "introspect", ["warning", "issuer=not_checked audience=not_checked"]),
                ("open", "jwks", ["warning", "issuer=not_checked audience=not_checked"]),
                ("open", "tokeninfo", ["warning", "audience=not_checked"]),
                ("bound", "introspect", ["ok", "issuer=checked audience=checked"]),
                ("bound", "tokeninfo", ["ok", "audience=checked"])):
            with self.subTest(secret=secret, mode=mode):
                self.use(db, secret, mode)
                self.assertEqual(db.sql("client", row)[0], expected)

    # --- The guard for listeners without TLS --------------------------------------------------------------------

    def test_the_plaintext_guard_refuses_when_it_cannot_see_the_listeners(self):
        idp = self.provider({"/check": {"active": True, "sub": "u"}})
        db = self.database()
        self.secret(db, "s", introspection_endpoint=idp.url + "/check")
        self.use(db, "s", "introspect")
        check = "SELECT quack_oauth_check_token('opaque-1')"
        self.assertEqual(db.value("client", check), "true", "no quack, no listener")
        db.sql("admin", "!listener quack:localhost:9494")
        self.assertEqual(db.value("client", check), "true")
        db.sql("admin", "!listener quack:example.test:9494")
        self.assertIn("bound to a non-loopback host", db.error("client", check))
        db.sql("client", "CREATE MACRO quack_server_list() AS TABLE SELECT 'quack:localhost' AS listen_uri")
        self.assertIn("bound to a non-loopback host", db.error("client", check))
        db.sql("client", "DROP MACRO TABLE quack_server_list")
        db.sql("admin", "!listener fails")
        self.assertIn("cannot list quack's listeners", db.error("client", check))
        self.assertIn("cannot list quack's listeners", db.error("client", "!authenticate session-1 opaque-1"))
        db.sql("admin", "SET quack_oauth_trust_plaintext = true")
        self.assertEqual(db.value("client", check), "true")

    def guarded_database(self):
        """A check that the guard lets through and the provider accepts."""
        idp = self.provider({"/check": {"active": True, "sub": "u"}})
        db = self.database()
        self.secret(db, "s", introspection_endpoint=idp.url + "/check")
        self.use(db, "s", "introspect")
        return db, "SELECT quack_oauth_check_token('opaque-1')"

    def test_the_plaintext_guard_does_not_list_all_functions(self):
        db, check = self.guarded_database()
        db.sql("admin", "CALL enable_logging('QueryLog')")
        for call in (check, "!authenticate session-1 opaque-1"):
            self.assertEqual(db.value("client", call), "true")
        logged = [row[0] for row in db.sql("admin", "SELECT message FROM duckdb_logs WHERE type = 'QueryLog'")]
        self.assertTrue(any("quack_oauth_check_token" in query for query in logged), logged)
        # It takes 20 ms or more, for each check.
        self.assertEqual([query for query in logged if "FROM system.main.duckdb_functions()" in query], [])

    def test_the_plaintext_guard_does_not_fetch_quack(self):
        db, check = self.guarded_database()
        repository = self.provider({})
        db.sql("admin", f"SET GLOBAL autoinstall_extension_repository = '{repository.url}'")
        db.sql("admin", "SET GLOBAL autoinstall_known_extensions = true")
        db.sql("admin", "SET GLOBAL autoload_known_extensions = true")
        self.assertEqual(db.value("client", check), "true")
        self.assertEqual(repository.asked, [])

    def test_the_plaintext_guard_sees_a_listener_that_came_during_the_transaction(self):
        db, check = self.guarded_database()
        db.sql("client", "BEGIN")
        self.assertEqual(db.value("client", check), "true")
        db.sql("admin", "!listener quack:example.test:9494")
        self.assertIn("bound to a non-loopback host", db.error("client", check))

    def test_a_bad_token_is_refused_with_and_without_a_listener(self):
        key, other = self.key(), self.key("key-2")
        db, idp = self.jwt_database(key, {"QUACK_OAUTH_JWKS_MIN_REFRESH_S": "1"}, issuer="https://a.test", audience="a")
        db.sql("admin", "SET quack_oauth_jwks_min_refresh_s = 1")
        now = int(time.time())
        good = {"iss": "https://a.test", "aud": "a", "sub": "u", "exp": now + 600}
        token = key.token(**good)
        head, body, signature = token.split(".")
        middle = len(signature) // 2
        altered = signature[:middle] + ("A" if signature[middle] != "A" else "B") + signature[middle + 1:]
        other.kid = other.jwk["kid"] = key.kid  # the same name, another key
        public = subprocess.run(["openssl", "rsa", "-in", str(key.path), "-pubout"], check=True,
                                capture_output=True).stdout
        hs_head = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": key.kid}).encode())
        hs = b64(hmac.new(public, f"{hs_head}.{body}".encode(), hashlib.sha256).digest())
        none_head = b64(json.dumps({"alg": "none", "typ": "JWT", "kid": key.kid}).encode())
        bad = {
            "expired": key.token(**{**good, "exp": now - 600}),
            "wrong_audience": key.token(**{**good, "aud": "b"}),
            "wrong_issuer": key.token(**{**good, "iss": "https://b.test"}),
            "invalid_signature": f"{head}.{body}.{altered}",
            "disallowed_algorithm": f"{hs_head}.{body}.{hs}",
        }
        for listener in (None, "quack:localhost:9494"):
            if listener:
                db.sql("admin", f"!listener {listener}")
            with self.subTest(listener=listener):
                self.assertEqual(self.reason(db, token), "ok")
                for reason, text in bad.items():
                    # A signature that does not fit asks for the keys again, which may be too early.
                    self.assertIn(self.reason(db, text), {f"authn:{reason}"} | (
                        {"authn:jwks_throttled"} if reason == "invalid_signature" else set()))
                self.assertEqual(self.reason(db, f"{none_head}.{body}."), "authn:disallowed_algorithm")
                self.assertNotEqual(self.reason(db, other.token(**good)), "ok")
        idp.answers["/keys"] = {"keys": [other.jwk]}
        time.sleep(3)
        self.assertEqual(self.reason(db, other.token(**good)), "ok")
        self.assertNotEqual(self.reason(db, token), "ok", "the key was replaced")

    # --- The time of the check is the time after the request ----------------------------------------------------

    def test_a_token_that_ends_during_the_request_is_refused(self):
        key = self.key()
        db, idp = self.jwt_database(key)
        db.sql("admin", "SET quack_oauth_clock_skew_s = 0")
        idp.delay = 3
        self.assertEqual(self.reason(db, key.token(sub="u", exp=int(time.time()) + 2)), "authn:expired")

        end = {}
        slow = self.provider({"/check": lambda token: (200, {"active": True, "sub": "u", "exp": end["at"]})})
        slow.delay = 3
        self.secret(db, "slow", introspection_endpoint=slow.url + "/check")
        for mode in ("introspect", "tokeninfo"):
            with self.subTest(mode):
                self.use(db, "slow", mode)
                end["at"] = int(time.time()) + 2
                self.assertEqual(self.reason(db, f"opaque-{mode}"), "authn:expired")


if __name__ == "__main__":
    unittest.main()
