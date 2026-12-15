"""Fixtures for the server-callback mode E2E suite (IDENTITY-CONTRACT §5).

- `keycloak`: the real Keycloak from test/integration/keycloak (docker compose), or the one at
  $KEYCLOAK_URL if set. Tokens come from real ROPC grants.
- `host`: a factory for quack_oauth_test_host processes: the production C++ startup path
  (QuackOauthHost::Start). quack is not linked into the host: it LOADs DuckDB's signed v2.0.1 release
  file, pinned by SHA-256 (IDENTITY-CONTRACT §8, P27), from $QUACK_OAUTH_QUACK_EXTENSION or
  build/quack_release/<platform>/ (scripts/fetch_quack_release.py).
- `client`: a factory for separate client processes running stock DuckDB 2.0.1 + stock quack.
"""

import base64
import json
import os
import platform
import queue
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "test" / "integration" / "keycloak" / "docker-compose.yml"
HOST_BIN = Path(os.environ.get("QUACK_OAUTH_TEST_HOST", ROOT / "build" / "test_host" / "quack_oauth_test_host"))
WINDOWS = sys.platform.startswith("win")


def duckdb_platform():
    arch = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64"
    if WINDOWS:
        return f"windows_{arch}"
    return f"{'osx' if sys.platform == 'darwin' else 'linux'}_{arch}"


# quack as the gateway runs it: the pinned release file, LOADed (P27). Exported, so `--version` and
# every host process see the same file.
QUACK_EXTENSION = Path(os.environ.get(
    "QUACK_OAUTH_QUACK_EXTENSION", ROOT / "build" / "quack_release" / duckdb_platform() / "quack.duckdb_extension"))
os.environ["QUACK_OAUTH_QUACK_EXTENSION"] = str(QUACK_EXTENSION)
AGENT = Path(__file__).resolve().parent / "client_agent.py"
REALM = "quack-test"
AUDIENCE = "erpl-gateway"


def b64json(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def claims(token):
    return b64json(token.split(".")[1])


class Keycloak:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.issuer = f"{self.base}/realms/{REALM}"
        self.jwks_uri = f"{self.issuer}/protocol/openid-connect/certs"

    def token(self, user="alice", client="erpl-gateway"):
        body = urllib.parse.urlencode(
            {
                "grant_type": "password",
                "client_id": client,
                "client_secret": f"{client}-test-secret",
                "username": user,
                "password": "secret",
            }
        ).encode()
        with urllib.request.urlopen(f"{self.issuer}/protocol/openid-connect/token", body, timeout=30) as r:
            return json.load(r)["access_token"]

    def principal(self, token):
        c = claims(token)
        return f"{c['iss']}#{c['sub']}"

    def issuer_arg(self):
        return f"{self.issuer}|{AUDIENCE}|{self.jwks_uri}"


@pytest.fixture(scope="session")
def keycloak():
    url = os.environ.get("KEYCLOAK_URL")
    started = False
    if not url:
        port = os.environ.get("KEYCLOAK_PORT", "18080")
        env = dict(os.environ, KEYCLOAK_PORT=port, KEYCLOAK_MGMT_PORT=os.environ.get("KEYCLOAK_MGMT_PORT", "19000"))
        subprocess.run(
            ["docker", "compose", "-p", "quack-oauth-sc", "-f", str(COMPOSE), "up", "-d", "--quiet-pull"],
            check=True,
            env=env,
        )
        started = True
        url = f"http://localhost:{port}"
    deadline = time.time() + 240
    while True:
        try:
            urllib.request.urlopen(f"{url}/realms/{REALM}", timeout=5).read()
            break
        except Exception:
            if time.time() > deadline:
                raise
            time.sleep(2)
    yield Keycloak(url)
    if started and not os.environ.get("KEEP_KEYCLOAK"):
        subprocess.run(["docker", "compose", "-p", "quack-oauth-sc", "-f", str(COMPOSE), "down", "-v"], check=False)


class Host:
    """One quack_oauth_test_host process. Commands go over stdin, one reply line each."""

    def __init__(self, tmp_path, keycloak, args=(), env=None, expect_start=True):
        self.audit_path = tmp_path / f"audit-{time.time_ns()}.jsonl"
        self.stderr_path = tmp_path / f"host-stderr-{time.time_ns()}.log"
        cmd = [str(HOST_BIN), "--listen", "quack:localhost:0", "--audit-file", str(self.audit_path)]
        if keycloak is not None:
            cmd += ["--issuer", keycloak.issuer_arg()]
        cmd += list(args)
        if "--clock-skew-s" not in args:
            # Keycloak shares this machine's clock. With a skew every token issued in the first
            # clock_skew_s after start counts as issued before it (F4); tests opt in explicitly, and
            # `--clock-skew-s -1` keeps the library default.
            cmd += ["--clock-skew-s", "0"]
        self.stdout_lines = []
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=open(self.stderr_path, "w"),
            text=True,
            env=dict(os.environ, **(env or {})),
        )
        self.lines = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        first = self._next(60)
        self.start_line = first
        if expect_start:
            assert first.startswith("LISTEN "), f"host did not start: {first} {self.stderr()}"
            self.uri = first.split(" ", 1)[1]

    def _pump(self):
        for line in self.proc.stdout:
            self.stdout_lines.append(line)
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def _next(self, timeout):
        line = self.lines.get(timeout=timeout)
        if line is None:
            raise RuntimeError("host exited: " + self.stderr())
        return line

    def cmd(self, line, timeout=60):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        return self._next(timeout)

    def ok(self, line, timeout=60):
        reply = self.cmd(line, timeout)
        assert reply.startswith("OK"), f"{line!r} -> {reply}"
        return reply[3:] if len(reply) > 3 else ""

    def query(self, sql):
        reply = self.cmd("query " + sql)
        if reply.startswith("ERR "):
            raise RuntimeError(json.loads(reply[4:]))
        return json.loads(reply[3:])

    def sessions(self):
        return json.loads(self.ok("sessions"))

    def live_quack_sessions(self):
        # quack's own listing minus the host's instance sentinel (F3), which is no client session
        return int(self.ok("live"))

    def audit(self):
        if not self.audit_path.exists():
            return []
        return [json.loads(l) for l in self.audit_path.read_text().splitlines() if l.strip()]

    def stderr(self):
        try:
            return self.stderr_path.read_text()
        except OSError:
            return ""

    def wait_for(self, predicate, timeout=30, interval=0.2):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(interval)
        return predicate()

    def stop(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.write("quit\n")
                self.proc.stdin.flush()
                self.proc.wait(timeout=30)
            except Exception:
                self.proc.kill()
                self.proc.wait()


class Client:
    """A separate process: stock DuckDB 2.0.1 Python + stock quack (INSTALL quack)."""

    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, str(AGENT)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def send(self, payload, timeout=120):
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        result = {}

        def read():
            result["line"] = self.proc.stdout.readline()

        t = threading.Thread(target=read, daemon=True)
        t.start()
        t.join(timeout)
        if "line" not in result or not result["line"]:
            raise TimeoutError(f"client did not answer {payload.get('op')}")
        return json.loads(result["line"])

    def send_async(self, payload):
        """Starts a command; returns a function that waits for its reply."""
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        box = {}

        def read():
            box["line"] = self.proc.stdout.readline()

        t = threading.Thread(target=read, daemon=True)
        t.start()

        def wait(timeout=120):
            t.join(timeout)
            if not box.get("line"):
                raise TimeoutError("client did not answer")
            return json.loads(box["line"])

        return wait

    def attach(self, uri, token, alias="gw", heartbeat=None):
        return self.send({"op": "attach", "uri": uri, "token": token, "alias": alias, "heartbeat": heartbeat})

    def query(self, sql):
        return self.send({"op": "query", "sql": sql})

    def pause(self):
        if WINDOWS:
            pytest.skip("SIGSTOP is POSIX-only")
        os.kill(self.proc.pid, signal.SIGSTOP)

    def resume(self):
        os.kill(self.proc.pid, signal.SIGCONT)

    def kill(self):
        if self.proc.poll() is None:
            if not WINDOWS:
                os.kill(self.proc.pid, signal.SIGCONT)
            self.proc.kill()
            self.proc.wait()

    def close(self):
        if self.proc.poll() is None:
            try:
                self.send({"op": "exit"}, timeout=10)
                self.proc.wait(timeout=10)
            except Exception:
                self.kill()


@pytest.fixture
def host(tmp_path, keycloak):
    hosts = []

    def make(*args, env=None, expect_start=True, issuer=True):
        h = Host(tmp_path, keycloak if issuer else None, args, env, expect_start)
        hosts.append(h)
        return h

    yield make
    for h in hosts:
        h.stop()


@pytest.fixture
def client():
    clients = []

    def make():
        c = Client()
        clients.append(c)
        return c

    yield make
    for c in clients:
        c.close()


LOGIN = "erpl-gateway login <gateway>"

# The client-visible text of every catalogue entry (IDENTITY-CONTRACT §4), asserted verbatim.
CATALOGUE = {
    "GW-A001": ("unauthenticated", "no bearer token was sent",
                f"Sign in with `{LOGIN}` and use the ATTACH line it prints."),
    "GW-A002": ("unauthenticated", "the token signature, issuer, algorithm or format is invalid",
                f"The token is not from an identity provider this gateway trusts. Run `{LOGIN}` again."),
    "GW-A003": ("unauthenticated", "the token has expired", f"Your sign-in expired. Run `{LOGIN}` and ATTACH again."),
    "GW-A004": ("unauthenticated", "the token was issued for another audience",
                f"The token was issued for another application. Sign in through `{LOGIN}`."),
    "GW-A005": ("forbidden", "the policy does not allow this tool for this principal",
                # review F6 (erpl-gateway G4): until the gateway has a policies page; the gateway's
                # src/core/error_codes.inc carries the same text byte for byte
                "Ask a gateway admin to grant the tool: `policies.grants` in gateway.yaml, then "
                "`erpl-gateway policies reload`."),
    "GW-A006": ("forbidden", "this SQL is outside the allowed grammar",
                "Call a pack tool: `FROM gw.<pack>.<tool>(...)` with literal arguments and simple filters. To count, "
                "group or join, fetch the rows first (`CREATE TEMP TABLE t AS FROM gw.<pack>.<tool>(...)` calls the "
                "tool once) and work on t. Raw SQL needs the admin role."),
    "GW-A007": ("forbidden", "the request contains several statements", "Send one statement per request."),
    "GW-A008": ("unauthenticated", "the session ended (expired, revoked or idle)",
                "Your session ended. Sign in again and rerun the query."),
    "GW-A009": ("unavailable", "the gateway is at its session limit",
                "Close other sessions or ask the admin to raise `identity.max_sessions`."),
    "GW-A010": ("unauthenticated", "the server token does not match",
                "No client fix; the attempt was audited as a security event."),
    "GW-A011": ("forbidden", "this function or statement is reserved to the gateway",
                "This statement is reserved to the gateway itself."),
    "GW-A012": ("unauthenticated", "the session has no bound principal",
                "Reconnect: ATTACH again with a fresh token."),
    "GW-A014": ("unauthenticated", "the token is not valid yet (issued in the future)",
                "The clocks of the gateway host and the identity provider differ by more than `clock_skew_s`. "
                "Sync the clocks (NTP)."),
    "GW-A015": ("unavailable", "the identity provider's signing keys could not be fetched",
                "Try again in a minute. If it persists, ask the gateway admin to run `erpl-gateway doctor`."),
    "GW-A016": ("unavailable", "the gateway restarted recently",
                f"Try again in a few seconds with a fresh sign-in: run `{LOGIN}` and ATTACH again."),
    "GW-A020": ("unavailable", "the quack callback settings are not the gateway's",
                "Internal: the gateway refuses to serve. Report it and check the audit log."),
}


def gw_text(gw_id, what=None, fix=None):
    code, default_what, default_fix = CATALOGUE[gw_id]
    return f"{gw_id} {code}: {what or default_what} - {fix or default_fix}"


def assert_gw(text, gw_id, code, what=None, fix=None):
    """Every user-visible denial carries its GW id and HLD stable code (IDENTITY-CONTRACT §4); the
    whole catalogue text is asserted too (`what` and `fix` where a denial replaces them)."""
    assert text is not None, "expected an error"
    assert f"{gw_id} {code}:" in text, f"expected '{gw_id} {code}:' in {text!r}"
    assert CATALOGUE[gw_id][0] == code
    assert gw_text(gw_id, what, fix) in text, f"expected {gw_text(gw_id, what, fix)!r} in {text!r}"
