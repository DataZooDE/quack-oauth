"""An identity provider that drops a TLS connection must not end DuckDB.

OpenSSL writes without MSG_NOSIGNAL, so a write to a closed connection raises SIGPIPE, which ends the DuckDB CLI
and every other program that does not ignore it. Every outgoing request of the extension runs here against a TLS
server on localhost that resets the connection.

Run: python3 -m unittest discover -s test/security -v   (Linux; uses the built shell and extension, and openssl)
QUACK_OAUTH_CLI and QUACK_OAUTH_EXTENSION point at another DuckDB CLI and a loadable extension for it.
"""

import base64
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

BUILD = Path(__file__).resolve().parents[2] / "build/release"
CLI = Path(os.environ.get("QUACK_OAUTH_CLI", str(BUILD / "duckdb")))
# DuckDB 2.0's shell does not link the extension in: load the built one
EXTENSION = os.environ.get("QUACK_OAUTH_EXTENSION", str(BUILD / "extension/quack_oauth/quack_oauth.duckdb_extension"))


def b64(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# Good enough to make the validator ask for the signing keys; never verified.
JWT = ".".join([b64({"alg": "RS256", "kid": "invented", "typ": "JWT"}),
                b64({"iss": "https://idp.test", "aud": "api", "sub": "nobody", "exp": 4102444800}), "c2ln"])


class Peer:
    """awaited: reads the request and resets while the answer is awaited; early: resets right after the
    handshake; answered: sends a good answer and resets."""

    def __init__(self, cert, key, kind):
        self.kind = kind
        self.asked = 0
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"https://localhost:{self.listener.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw):
        try:
            tls = self.context.wrap_socket(raw, server_side=True)
            if self.kind != "early":
                data = b""
                while b"\r\n\r\n" not in data:
                    data += tls.recv(65536) or b"\r\n\r\n"
            self.asked += 1
            if self.kind == "awaited":
                time.sleep(0.3)
            elif self.kind == "answered":
                body = json.dumps({"access_token": "invented", "token_type": "Bearer", "expires_in": 60,
                                   "active": False, "keys": []}).encode()
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n"
                            % len(body) + body)
            tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            tls.close()
        except OSError:
            pass

    def close(self):
        self.listener.close()


def client_secret(url):
    return (f"CREATE TEMPORARY SECRET c (TYPE quack_oauth, token_endpoint '{url}/token', "
            f"device_authorization_endpoint '{url}/device', client_id 'x', client_secret 'invented', "
            "refresh_token 'invented');\n")


def server_secret(url, mode):
    return (f"CREATE TEMPORARY SECRET s (TYPE quack_oauth_server, issuer 'https://idp.test', audience 'api', "
            f"jwks_uri '{url}/keys', introspection_endpoint '{url}/introspect', introspect_client_id 'x', "
            "introspect_client_secret 'invented');\n"
            f"SET quack_oauth_server_secret_name = 's'; SET quack_oauth_validation_mode = '{mode}';\n")


# name: the SQL, and what a failed request has to say
CALLS = {
    "login": (lambda url: client_secret(url) + "SELECT quack_oauth_login('c');\n", "did not return a valid"),
    "refresh": (lambda url: client_secret(url) + "SELECT quack_oauth_refresh('c');\n", "did not return a valid"),
    "device login": (lambda url: client_secret(url) + "SELECT quack_oauth_device_login('c');\n",
                     "did not return a valid"),
    "JWKS": (lambda url: server_secret(url, "jwks") + f"SELECT quack_oauth_check_token('{JWT}') AS ok;\n", "false"),
    "introspection": (lambda url: server_secret(url, "introspect")
                      + "SELECT quack_oauth_check_token('opaque') AS ok;\n", "false"),
    "tokeninfo": (lambda url: server_secret(url, "tokeninfo")
                  + "SELECT quack_oauth_check_token('opaque') AS ok;\n", "false"),
}


@unittest.skipUnless(sys.platform == "linux", "needs Linux signal behaviour")
class BrokenTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert CLI.is_file(), f"Build the shell first: {CLI}"
        assert shutil.which("openssl"), "needs the openssl program"
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.cert, cls.key = f"{cls.work.name}/cert.pem", f"{cls.work.name}/key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                        "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", cls.key,
                        "-out", cls.cert], check=True, capture_output=True)

    def run_sql(self, call, kind):
        sql, says = CALLS[call]
        peer = Peer(self.cert, self.key, kind)
        self.addCleanup(peer.close)
        script = f"LOAD '{EXTENSION}';\n" + sql(peer.url) + "SELECT 'still' || ' here' AS after;\n"
        env = {"PATH": os.environ.get("PATH", "/usr/bin"), "HOME": self.work.name, "SSL_CERT_FILE": self.cert,
               "DATAZOO_DISABLE_TELEMETRY": "1"}
        run = subprocess.run([str(CLI), "-unsigned", "-no-init"], input=script, capture_output=True, text=True,
                             env=env, cwd=self.work.name, timeout=60)
        out = run.stdout + run.stderr
        if run.returncode < 0:
            self.fail(f"DuckDB was killed by {signal.Signals(-run.returncode).name}")
        self.assertGreater(peer.asked, 0, out)
        self.assertIn("still here", out)
        return out, says

    def test_reset_while_the_answer_is_awaited(self):
        for call in CALLS:
            with self.subTest(call):
                out, says = self.run_sql(call, "awaited")
                self.assertIn(says, out)

    def test_reset_right_after_the_handshake(self):
        for call in CALLS:
            with self.subTest(call):
                out, says = self.run_sql(call, "early")
                self.assertIn(says, out)

    def test_reset_after_a_good_answer(self):
        # no polling loop: a device login would wait for its interval
        for call in ("login", "JWKS", "introspection", "tokeninfo"):
            with self.subTest(call):
                self.run_sql(call, "answered")
