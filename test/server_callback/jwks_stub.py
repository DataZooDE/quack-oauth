"""A local identity provider stand-in for JWKS tests: its own RSA keys, a JWKS endpoint, signed tokens.

Keycloak cannot re-key a kid in place, so key-rotation and slow-endpoint tests use this instead. The
host verifies these tokens exactly like Keycloak's (RS256, iss/aud/exp/iat); only the issuer differs.

    stub = JwksStub()                     # serves {"keys": [key under kid "k1"]}
    token = stub.token("alice")           # signed with the current key
    stub.rotate()                         # new key material, same kid
    stub.trickle = True                   # answer one body byte every 300 ms, never finishing in time
"""

import base64
import json
import socket
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

AUDIENCE = "erpl-gateway"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int_b64(n):
    return b64url(n.to_bytes((n.bit_length() + 7) // 8, "big"))


class JwksStub:
    def __init__(self, kid="k1"):
        self.kid = kid
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.fetches = 0
        self.trickle = False
        self.status = 200  # HTTP status of the JWKS answer
        self.body = None  # bytes to send instead of the JWKS document
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.issuer = f"https://stub-idp.invalid/{self.port}"
        self.jwks_uri = f"http://127.0.0.1:{self.port}/jwks"
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def issuer_arg(self):
        return f"{self.issuer}|{AUDIENCE}|{self.jwks_uri}"

    def rotate(self):
        """New key material under the same kid (a same-kid rotation)."""
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self):
        pub = self.key.public_key().public_numbers()
        return {"keys": [{"kty": "RSA", "kid": self.kid, "alg": "RS256", "use": "sig",
                          "n": _int_b64(pub.n), "e": _int_b64(pub.e)}]}

    def token(self, sub, lifetime=300, sign_with=None, iat_offset=0, claims=None):
        """`iat_offset` shifts iat (and exp with it) against this machine's clock: an IdP whose clock
        runs ahead (> 0) or a token issued long ago (< 0). `claims` adds or overrides payload claims."""
        now = int(time.time()) + iat_offset
        head = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.kid}).encode())
        payload = {"iss": self.issuer, "aud": AUDIENCE, "sub": sub, "iat": now, "exp": now + lifetime}
        payload.update(claims or {})
        body = b64url(json.dumps(payload).encode())
        key = sign_with or self.key
        sig = key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{body}.{b64url(sig)}"

    def _accept(self):
        while not self.closed:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            self.fetches += 1
            body = self.body if self.body is not None else json.dumps(self.jwks()).encode()
            if self.trickle:
                # headers at once, then one byte every 300 ms: every single read finishes well within a
                # per-operation timeout, the whole response never within a connect's deadline
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n")
                for i in range(len(body)):
                    if self.closed:
                        return
                    conn.sendall(body[i:i + 1])
                    time.sleep(0.3)
                return
            head = b"HTTP/1.1 %d X\r\nContent-Type: application/json\r\nConnection: close\r\n" % self.status
            conn.sendall(head + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.closed = True
        self.sock.close()
