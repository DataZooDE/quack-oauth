"""B5: server-callback mode authentication, registry, sweeper (IDENTITY-CONTRACT I0-I3, I6-I8).

Setup per §5: quack_oauth_test_host starts quack through QuackOauthHost::Start (CreateServer with a
hex token, never quack_serve); Keycloak is real; every client is a separate stock DuckDB 2.0.1
process with stock quack.
"""

import json
import threading
import time

import pytest

from conftest import AUDIENCE, assert_gw, b64url, claims


def connect(client, h, token, **kw):
    c = client()
    r = c.attach(h.uri, token, **kw)
    return c, r


def whoami(c):
    r = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT gw_whoami()')")
    assert r["ok"], r
    return r["rows"][0][0]


# --- I2: authentication -------------------------------------------------------------------------


def test_valid_token_is_accepted_and_bound(host, client, keycloak):
    h = host()
    token = keycloak.token("alice")
    c, r = connect(client, h, token)
    assert r["ok"], r
    assert whoami(c) == keycloak.principal(token)
    sessions = h.sessions()
    assert len(sessions) == 1 and sessions[0]["state"] == "BOUND"
    assert sessions[0]["principal"] == keycloak.principal(token)
    assert any(a["event"] == "authn_ok" for a in h.audit())


def test_es256_token_is_accepted(host, client, keycloak):
    h = host()
    token = keycloak.token("alice", client="erpl-gateway-es256")
    assert json.loads(__import__("base64").urlsafe_b64decode(token.split(".")[0] + "=="))["alg"] == "ES256"
    c, r = connect(client, h, token)
    assert r["ok"], r
    assert whoami(c) == keycloak.principal(token)


def test_a001_no_bearer_token(host, client):
    """Stock quack refuses an empty TOKEN on the client side, so the empty bearer is `Bearer `."""
    h = host()
    _, r = connect(client, h, "Bearer ")
    assert not r["ok"]
    assert_gw(r["error"], "GW-A001", "unauthenticated")
    assert h.sessions() == []


def test_a002_tampered_signature(host, client, keycloak):
    h = host()
    head, payload, sig = keycloak.token("alice").split(".")
    mid = len(sig) // 2
    sig = sig[:mid] + ("A" if sig[mid] != "A" else "B") + sig[mid + 1 :]
    _, r = connect(client, h, f"{head}.{payload}.{sig}")
    assert_gw(r["error"], "GW-A002", "unauthenticated")
    assert h.sessions() == []


def test_a002_alg_none(host, client, keycloak):
    h = host()
    payload = keycloak.token("alice").split(".")[1]
    forged = b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode()) + "." + payload + "."
    _, r = connect(client, h, forged)
    assert_gw(r["error"], "GW-A002", "unauthenticated")


def test_a002_hs256(host, client, keycloak):
    import hashlib
    import hmac

    h = host()
    payload = keycloak.token("alice").split(".")[1]
    head = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    sig = b64url(hmac.new(b"guessed-secret", f"{head}.{payload}".encode(), hashlib.sha256).digest())
    _, r = connect(client, h, f"{head}.{payload}.{sig}")
    assert_gw(r["error"], "GW-A002", "unauthenticated")


def test_a002_garbage_token(host, client, keycloak):
    h = host()
    _, r = connect(client, h, "not-a-jwt")
    assert_gw(r["error"], "GW-A002", "unauthenticated")
    # A denial throws from the callback; DuckDB 2.0 invalidates the whole database when a function
    # that is not marked fallible throws. The server must keep serving after any number of denials.
    for _ in range(3):
        connect(client, h, "not-a-jwt")
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    assert whoami(c)
    assert h.query("SELECT 42") == [["42"]]


def test_a003_expired_token(host, client, keycloak):
    h = host()
    token = keycloak.token("alice", client="erpl-gateway-short")
    time.sleep(max(0, claims(token)["exp"] - time.time()) + 1.5)
    _, r = connect(client, h, token)
    assert_gw(r["error"], "GW-A003", "unauthenticated")


def test_a004_wrong_audience(host, client, keycloak):
    h = host()
    token = keycloak.token("alice", client="erpl-gateway-other-aud")
    assert AUDIENCE not in claims(token)["aud"]
    _, r = connect(client, h, token)
    assert_gw(r["error"], "GW-A004", "unauthenticated")


def test_a014_nbf_in_the_future(host, client, keycloak):
    h = host()
    token = keycloak.token("alice", client="erpl-gateway-nbf")
    assert claims(token)["nbf"] > time.time() + 3600
    _, r = connect(client, h, token)
    assert_gw(r["error"], "GW-A014", "unauthenticated")


def test_raw_validation_text_never_reaches_the_client(host, client, keycloak):
    h = host()
    _, r = connect(client, h, "not-a-jwt")
    assert "malformed" not in r["error"] and "invalid_signature" not in r["error"]


# --- I2/I4: the callback cannot be called from client SQL ---------------------------------------

AUTHN = "system.main.quack_oauth_server_authenticate"


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT {AUTHN}('forged-id', 'Bearer x', 'guess')",
        f"SELECT upper(CAST({AUTHN}('forged-id', 'Bearer x', 'guess') AS VARCHAR))",
        f"SELECT * FROM (SELECT {AUTHN}('forged-id', 'Bearer x', 'guess') AS b) t",
        f"SELECT * FROM query('SELECT {AUTHN}(''forged-id'', ''Bearer x'', ''guess'')')",
        "SELECT system.main.quack_oauth_server_authorize('forged-id', 'SELECT 1')",
    ],
    ids=["direct", "nested", "subquery", "query-string", "authz-callback"],
)
def test_client_cannot_call_the_callbacks(host, client, keycloak, sql):
    h = host()
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    before = principals(h)
    r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(sql))
    assert_gw(r["error"], "GW-A011", "forbidden",
              what="the " + ("authorization" if "authorize" in sql else "authentication")
              + " callback is called by quack only")
    assert principals(h) == before


def test_client_cannot_call_authn_through_a_view_or_macro(host, client, keycloak):
    h = host()
    c, _ = connect(client, h, keycloak.token("alice"))
    for setup, call in [
        (f"CREATE VIEW v_auth AS SELECT {AUTHN}('forged-id', 'Bearer x', 'guess') AS b", "SELECT * FROM v_auth"),
        (f"CREATE MACRO m_auth(a, b, c) AS {AUTHN}(a, b, c)", "SELECT m_auth('forged-id', 'Bearer x', 'guess')"),
    ]:
        r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(setup))
        assert r["ok"], r
        r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(call))
        assert_gw(r["error"], "GW-A011", "forbidden", what="the authentication callback is called by quack only")
    assert len(h.sessions()) == 1


def test_macro_named_like_the_callback_cannot_be_created(host, client, keycloak):
    h = host()
    c, _ = connect(client, h, keycloak.token("alice"))
    for sql in [
        "CREATE MACRO quack_oauth_server_authenticate(a, b, c) AS true",
        "CREATE MACRO main.QUACK_OAUTH_SERVER_AUTHORIZE(a, b) AS b",
        "CREATE OR REPLACE TEMP MACRO quack_check_token(a, b, c) AS true",
        "CREATE VIEW quack_oauth_sessions AS SELECT 1",
    ]:
        r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(sql))
        assert_gw(r["error"], "GW-A011", "forbidden")


def test_a_shadowing_macro_does_not_replace_the_callback(host, client, keycloak):
    """Even a macro the host itself creates in main cannot shadow the system.main-qualified callback."""
    h = host()
    h.query("CREATE MACRO quack_oauth_server_authenticate(a, b, c) AS true")
    _, r = connect(client, h, "not-a-jwt")
    assert_gw(r["error"], "GW-A002", "unauthenticated")
    assert h.sessions() == []


def test_a010_server_token_mismatch_is_a_security_event(host, keycloak):
    """Only a context without a quack session reaches the token check: here the host's own."""
    h = host()
    with pytest.raises(RuntimeError) as err:
        h.query(f"SELECT {AUTHN}('id', 'Bearer {keycloak.token('alice')}', 'not-the-server-token')")
    assert_gw(str(err.value), "GW-A010", "unauthenticated")
    assert any(a["event"] == "security" and a["error_id"] == "GW-A010" for a in h.audit())
    assert h.sessions() == []


# --- I0: callbacks are ours, set once, fail closed ------------------------------------------------


def test_callback_settings_are_ours_and_locked(host, client, keycloak):
    h = host()
    rows = h.query(
        "SELECT name, value FROM duckdb_settings() WHERE name IN ('quack_authentication_function', "
        "'quack_authorization_function', 'lock_configuration', 'quack_enable_reconnects', 'quack_result_ttl') "
        "ORDER BY name"
    )
    assert rows == [
        ["lock_configuration", "true"],
        ["quack_authentication_function", AUTHN],
        ["quack_authorization_function", "system.main.quack_oauth_server_authorize"],
        ["quack_enable_reconnects", "false"],
        ["quack_result_ttl", "60"],
    ]
    c, _ = connect(client, h, keycloak.token("alice"))
    for sql in ["SET GLOBAL quack_authorization_function = 'quack_nop_authorization'",
                "SET enable_profiling = 'json'", "SET GLOBAL enable_logging = false"]:
        r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(sql))
        assert not r["ok"] and "the configuration has been locked" in r["error"], (sql, r)


def test_start_refuses_when_callbacks_are_not_ours(host):
    h = host(env={"QUACK_OAUTH_TEST_SABOTAGE_START": "1"}, expect_start=False)
    assert h.start_line.startswith("FAILED ")
    assert_gw(json.loads(h.start_line[len("FAILED "):]), "GW-A020", "unavailable")
    assert any(a["event"] == "serving_refused" and a["error_id"] == "GW-A020" for a in h.audit())


@pytest.mark.parametrize("flag", ["--force-mbedtls-unsafe", "--preset-mbedtls-util"])
def test_start_refuses_a_random_source_that_is_not_the_csprng(host, flag):
    """quack draws connection ids (bearer credentials, I8) and its keys from DuckDB's EncryptionUtil.
    With force_mbedtls_unsafe that is a non-cryptographic RandomEngine; any util that is not the
    gateway's OpenSSL one is refused too."""
    h = host(flag, expect_start=False)
    assert h.start_line.startswith("FAILED "), h.start_line
    text = json.loads(h.start_line[len("FAILED "):])
    assert_gw(text, "GW-A020", "unavailable", what="DuckDB's random source is not the gateway's OpenSSL CSPRNG")
    assert any(a["event"] == "serving_refused" and a["error_id"] == "GW-A020" for a in h.audit())


def test_default_sweep_interval_is_one_second(host, client, keycloak):
    """The sweeper runs every second by default: an expired session is terminated within ~1 s of exp
    (exp has 1 s resolution), with no --sweep-ms given."""
    h = host()
    token = keycloak.token("alice", client="erpl-gateway-short")
    exp = claims(token)["exp"]
    c, r = connect(client, h, token)
    assert r["ok"], r
    assert h.wait_for(lambda: h.sessions() == [], timeout=30)
    terminated = [a["ts"] for a in h.audit() if a["event"] == "session_terminated"]
    assert terminated and terminated[0] - exp <= 2, (terminated, exp)


def test_setting_drift_stops_the_server(host, client, keycloak):
    h = host("--sweep-ms", "500")
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"]
    h.ok("drift")
    assert h.wait_for(lambda: h.ok("serving") == "false", timeout=10)
    assert any(a["event"] == "serving_stopped" and a["error_id"] == "GW-A020" for a in h.audit())
    _, r = connect(client, h, keycloak.token("bob"))
    assert not r["ok"]


def test_quack_stop_is_denied(host, client, keycloak):
    h = host()
    c, _ = connect(client, h, keycloak.token("alice"))
    for sql in [f"SELECT * FROM quack_stop('{h.uri}')", f"CALL quack_stop('{h.uri}')",
                "SELECT * FROM quack_serve('quack:localhost:0')"]:
        r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(sql))
        assert_gw(r["error"], "GW-A011", "forbidden")
    assert h.ok("serving") == "true"


def test_forced_quack_stop_is_noticed_without_touching_freed_memory(host, client, keycloak):
    h = host("--sweep-ms", "300")
    c, _ = connect(client, h, keycloak.token("alice"))
    assert h.ok("force-stop") == "stopped"
    assert h.wait_for(lambda: h.ok("serving") == "false", timeout=10)
    assert any(a["event"] == "serving_stopped" and a["detail"] == "the quack server is gone" for a in h.audit())
    h.ok("sweep")  # a further tick must not dereference the freed server (ASan run: clean)
    assert h.proc.poll() is None


# --- I1: the token stays in memory ----------------------------------------------------------------


def test_server_token_appears_nowhere(host, client, keycloak, tmp_path):
    """I1: with every log type and profiling on, the server token is in no log, setting, secret,
    server list, error, version output or audit row. The host checks each surface for the exact token
    (it never prints it); the test also rejects any 64-hex value that is not a known audit HMAC."""
    import re

    profiles = tmp_path / "profiles"
    profiles.mkdir()
    h = host("--all-logging", str(profiles))
    jwt = keycloak.token("alice")
    c, _ = connect(client, h, jwt)
    whoami(c)
    _, bad = connect(client, h, "not-a-jwt")
    failed = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1/0')")
    surfaces = {
        "duckdb_logs": h.query("SELECT * FROM duckdb_logs"),
        "duckdb_settings": h.query("SELECT name, value FROM duckdb_settings()"),
        "duckdb_secrets": h.query("SELECT * FROM duckdb_secrets()"),
        "quack_server_list": h.query("SELECT * FROM quack_server_list()"),
        "version": subprocess_version(),
        "client_errors": [bad, failed],
        "host_stdout": "".join(h.stdout_lines),
        "host_stderr": h.stderr(),
        "audit": h.audit_path.read_text(),
        "profiling": "".join(p.read_text() for p in sorted(profiles.glob("*.json"))),
    }
    assert (profiles / "profile-host.json").exists(), "the profiling hook works (host connection)"
    # The test host asked for profiling on every connection before start; the host switched it off
    # again on quack's connections, where the callbacks' bound parameters would show as constants.
    for p in profiles.glob("profile-[0-9]*.json"):  # only connections opened before start profile
        assert "quack_oauth_server_" not in p.read_text(), "quack's callback connections must not profile"
    assert surfaces["duckdb_logs"], "logging is on, so there must be log rows to scan"
    hmacs = {a["session_hmac"] for a in h.audit() if a["session_hmac"]}
    for name, value in surfaces.items():
        text = value if isinstance(value, str) else json.dumps(value)
        path = tmp_path / f"surface-{name}.txt"
        path.write_text(text)
        assert h.ok(f"scan-token {path}") == "absent", f"the server token leaked into {name}"
        assert jwt not in text, f"the client token leaked into {name}"
        for candidate in re.findall(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", text):
            assert candidate in hmacs, f"a server-token shaped value leaked into {name}"


def subprocess_version():
    import subprocess

    from conftest import HOST_BIN

    return subprocess.run([str(HOST_BIN), "--version"], capture_output=True, text=True, check=True).stdout


# --- I7: bounded ----------------------------------------------------------------------------------


def test_concurrent_connects_get_distinct_principals(host, client, keycloak):
    h = host()
    ta, tb = keycloak.token("alice"), keycloak.token("bob")
    h.ok("arm authn.before_reserve 2")  # both connects are inside authn at the same time
    ca, cb = client(), client()
    wa = ca.send_async({"op": "attach", "uri": h.uri, "token": ta, "alias": "gw"})
    wb = cb.send_async({"op": "attach", "uri": h.uri, "token": tb, "alias": "gw"})
    assert wa()["ok"] and wb()["ok"]
    assert whoami(ca) == keycloak.principal(ta)
    assert whoami(cb) == keycloak.principal(tb)


def test_concurrent_connects_at_the_last_free_slot_admit_exactly_one(host, client, keycloak):
    h = host("--max-sessions", "2")
    c1, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"]
    h.ok("arm authn.before_reserve 2")
    cb, cc = client(), client()
    wb = cb.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("bob"), "alias": "gw"})
    wc = cc.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("carol"), "alias": "gw"})
    results = [wb(), wc()]
    assert sorted(r["ok"] for r in results) == [False, True], results
    assert_gw(next(r["error"] for r in results if not r["ok"]), "GW-A009", "unavailable")
    assert len(h.sessions()) == 2


def test_per_principal_cap(host, client, keycloak):
    h = host("--max-per-principal", "2")
    for _ in range(2):
        _, r = connect(client, h, keycloak.token("alice"))
        assert r["ok"]
    _, r = connect(client, h, keycloak.token("alice"))
    assert_gw(r["error"], "GW-A009", "unavailable")
    _, r = connect(client, h, keycloak.token("bob"))
    assert r["ok"], "another principal is not affected"


# --- I6: expiry and termination -------------------------------------------------------------------


def test_statement_after_exp_fails_with_a003(host, client, keycloak):
    h = host("--sweep-ms", "600000")  # the sweeper stays out of the way: authz alone must refuse
    token = keycloak.token("alice", client="erpl-gateway-short")
    c, r = connect(client, h, token)
    assert r["ok"]
    assert whoami(c)
    time.sleep(max(0, claims(token)["exp"] - time.time()) + 1)
    r = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 42')")
    assert_gw(r["error"], "GW-A003", "unauthenticated")


# A server-side table, so every row must come from the host. (A query over range() alone keeps
# producing rows on the client after the host is killed: stock quack runs it client-side.)
BIG_ROWS = 30_000_000
STREAM_SQL = "SELECT * FROM quack_query_by_name('gw', 'SELECT i FROM big')"


def make_big(h):
    h.query(f"CREATE TABLE big AS SELECT range AS i FROM range({BIG_ROWS})")


def test_long_stream_is_cut_after_exp(host, client, keycloak):
    """Measures the I6 residual window: how long and how many rows a stream runs past exp."""
    h = host("--sweep-ms", "1000")
    make_big(h)
    token = keycloak.token("alice", client="erpl-gateway-short")
    exp = claims(token)["exp"]
    c, _ = connect(client, h, token)
    r = c.send({"op": "stream", "sql": STREAM_SQL, "chunk": 2048, "pause_ms": 5, "max_s": 90}, timeout=120)
    assert not r["ok"], f"the stream must be cut: {r['rows']} of {BIG_ROWS} rows, {r['error']}"
    assert r["rows"] < BIG_ROWS
    rows_after = r["rows"] - max([s[1] for s in r["samples"] if s[0] <= exp] or [0])
    window_s = r["t_error"] - exp
    print(f"\nI6 residual window (1 s sweep): cut {window_s * 1000:.0f} ms after exp, {rows_after} rows "
          f"({rows_after // 2048} client batches) read after exp, error={r['error'][:80]!r}")
    # exp has 1 s resolution; one sweep (1 s here); then the client drains what it had fetched ahead.
    assert window_s < 1.0 + 1.0 + 3.0, "cut within one sweep plus the client's fetch-ahead"
    # GW-A008 while the stream exists; quack's generic error once the session is gone (§6).
    assert "GW-A008" in r["error"] or "Invalid connection id" in r["error"], r["error"]
    assert h.wait_for(lambda: h.sessions() == [], timeout=10)
    assert any(a["event"] == "session_terminated" and a["detail"] == "expired" for a in h.audit())


def test_stream_sees_a008_while_it_exists_then_the_generic_error(host, client, keycloak):
    """With the sweeper paused between Interrupt and Disconnect, the in-flight FETCH gets GW-A008."""
    h = host("--sweep-ms", "600000")
    make_big(h)
    token = keycloak.token("alice")
    c, _ = connect(client, h, token)
    wait = c.send_async({"op": "stream", "sql": STREAM_SQL, "chunk": 2048, "pause_ms": 5, "max_s": 90})
    time.sleep(1.5)
    h.ok("arm sweeper.after_interrupt 0")
    h.ok("revoke " + keycloak.principal(token))
    assert h.ok("wait sweeper.after_interrupt 1 10000") == ""
    r = wait(60)
    assert not r["ok"] and r["rows"] < BIG_ROWS, r
    assert_gw(r["error"], "GW-A008", "unauthenticated")
    h.ok("release sweeper.after_interrupt")
    r = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
    assert not r["ok"]
    assert "GW-A008" not in r["error"], "after removal the client sees quack's generic error (accepted, §6)"
    assert h.wait_for(lambda: h.sessions() == [], timeout=10)


def test_revoked_principal_cannot_reconnect_with_an_old_token(host, client, keycloak):
    h = host()
    token = keycloak.token("alice")
    c, _ = connect(client, h, token)
    h.ok("revoke " + keycloak.principal(token))
    assert h.wait_for(lambda: h.sessions() == [], timeout=10)
    _, r = connect(client, h, token)
    assert_gw(r["error"], "GW-A008", "unauthenticated")
    time.sleep(1.1)  # iat has one-second resolution
    _, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], "a token issued after the revocation is accepted"


def test_idle_session_is_reaped(host, client, keycloak):
    h = host("--idle-timeout-s", "2", "--sweep-ms", "500")
    c, _ = connect(client, h, keycloak.token("alice"))
    whoami(c)
    assert h.wait_for(lambda: h.sessions() == [], timeout=15)
    assert h.live_quack_sessions() == 0
    assert any(a["event"] == "session_terminated" and a["detail"] == "idle" for a in h.audit())


def test_lease_dead_session_is_reaped(host, client, keycloak):
    h = host("--sweep-ms", "500")
    c, _ = connect(client, h, keycloak.token("alice"), heartbeat=2)
    whoami(c)
    c.pause()  # no more heartbeats from this client
    try:
        assert h.wait_for(lambda: h.sessions() == [], timeout=20)
        assert h.live_quack_sessions() == 0
        assert any(a["event"] == "session_terminated" and a["detail"] == "lease_dead" for a in h.audit())
    finally:
        c.resume()


def test_sweep_during_authn_before_bind_leaves_no_session(host, client, keycloak):
    h = host("--sweep-ms", "300")
    h.ok("arm authn.after_reserve 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.after_reserve 1 30000") == ""
    time.sleep(1.0)  # several sweeps: the PENDING reservation is older than one interval and is reaped
    h.ok("release authn.after_reserve")
    r = wait()
    assert_gw(r["error"], "GW-A012", "unauthenticated")
    assert h.sessions() == [] and h.live_quack_sessions() == 0


def test_sweep_during_authn_after_bind_leaves_no_unbound_live_session(host, client, keycloak):
    h = host("--sweep-ms", "300")
    h.ok("arm authn.after_bind 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.after_bind 1 30000") == ""
    time.sleep(1.0)  # the BOUND entry is not live in quack yet; once older than an interval it is reaped
    h.ok("release authn.after_bind")
    r = wait()
    # quack then inserts a session with no registry entry: any statement gets A012, and the next sweep
    # disconnects the orphan.
    if r["ok"]:
        q = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
        assert not q["ok"]
    assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
    assert h.sessions() == []


def test_a012_statement_on_unbound_session(host, client, keycloak):
    """A statement on a session the registry does not know is refused (orphan path, I3)."""
    h = host("--sweep-ms", "600000")
    h.ok("arm authn.after_bind 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.after_bind 1 30000") == ""
    h.ok("revoke " + keycloak.principal(keycloak.token("alice")))  # entry -> TERMINATING before quack inserts
    h.ok("release authn.after_bind")
    r = wait()
    if r["ok"]:
        q = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
        assert_gw(q["error"], "GW-A012", "unauthenticated")


# --- I8: connection ids are bearer credentials -----------------------------------------------------


def test_audit_never_carries_a_raw_connection_id(host, client, keycloak):
    h = host()
    c, _ = connect(client, h, keycloak.token("alice"))
    ids = [r[0] for r in h.query("SELECT connection_id FROM quack_active_connections()")]
    text = h.audit_path.read_text()
    for raw in ids:
        assert raw not in text
    assert all(a["key_id"] == "test-k1" for a in h.audit())
    assert any(len(a["session_hmac"]) == 64 for a in h.audit())


def principals(h):
    return sorted((s["principal"], s["state"], s["hmac"]) for s in h.sessions())


def sql_str(s):
    return "'" + s.replace("'", "''") + "'"
