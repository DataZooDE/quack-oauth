"""B5: server-callback mode authentication, registry, sweeper (IDENTITY-CONTRACT I0-I3, I6-I8).

Setup per §5 and §8: quack_oauth_test_host LOADs DuckDB's signed v2.0.1 quack release file (pinned,
never linked) and starts serving through QuackOauthHost::Start (quack_serve on the host's own
connection, with a hex token); Keycloak is real; every client is a separate stock DuckDB 2.0.1 process
with stock quack.
"""

import json
import shutil
import subprocess
import sys
import threading
import time

import pytest

from conftest import AUDIENCE, HOST_BIN, QUACK_EXTENSION, WINDOWS, assert_gw, b64url, claims


def connect(client, h, token, **kw):
    c = client()
    r = c.attach(h.uri, token, **kw)
    return c, r


def whoami(c):
    r = c.query("SELECT * FROM gw.gwtest.whoami()")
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


def test_host_starts_with_external_access_off(host, client, keycloak):
    """erpl-gateway switches external access off after its pinned LOADs (P29) and only then starts the
    host (the host sets the configuration lock). Start must not depend on SQL that reads the
    extension directory, such as duckdb_extensions(), which external access off refuses. The gateway
    allows the requests for the signing keys, and only these, in the host's configuration."""
    h = host("--external-access-off", "--allow-key-fetch")
    assert h.query("SELECT current_setting('enable_external_access')") == [["false"]]
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    assert whoami(c) == keycloak.principal(keycloak.token("alice"))


def test_external_access_off_refuses_logins_without_the_hosts_option(host, client, keycloak):
    """The audit tells the host's author what to do. The client learns nothing about the host."""
    h = host("--external-access-off")
    c, r = connect(client, h, keycloak.token("alice"))
    assert_gw(r["error"], "GW-A015", "unavailable")
    for internal in ("external_access", "allow_key_fetch", "jwks", keycloak.issuer):
        assert internal not in r["error"], r["error"]
    denied = [a for a in h.audit() if a["event"] == "authn_denied"]
    assert len(denied) == 1 and not denied[0]["principal"], denied
    assert denied[0]["detail"] == (
        f"token verification failed: the signing keys of {keycloak.issuer} cannot be fetched: "
        "enable_external_access is false in this database. For the author of the host: "
        "QuackOauthServerConfig::allow_key_fetch_without_external_access = true, set before "
        "QuackOauthHost::Start, allows the requests to the configured jwks_uri addresses, and nothing else")
    assert h.sessions() == []


@pytest.mark.parametrize("listen", ["quack:[::1]:0", "quack:127.0.0.1:0"])
def test_host_listens_on_an_address_literal(host, client, keycloak, listen):
    """erpl-gateway resolves listen.quack itself and passes the address it binds as a literal
    (`localhost` is [::1] on most machines). The host's own sentinel connection must reach it."""
    h = host("--listen", listen)
    assert h.uri.startswith(listen.rsplit(":", 1)[0] + ":"), h.uri
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    assert whoami(c) == keycloak.principal(keycloak.token("alice"))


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


CLOCK_SKEW_WHAT = "the token is not valid yet (issued in the future)"
CLOCK_SKEW_FIX = ("The clocks of the gateway host and the identity provider differ by more than `clock_skew_s`. "
                  "Sync the clocks (NTP).")


def test_a014_token_issued_in_the_future_says_the_clocks_differ(host, client):
    """An IdP whose clock runs ahead issues a token with iat (no nbf) beyond the skew: the client is told
    the token is not valid yet and the clocks differ, never that it has expired."""
    from jwks_stub import JwksStub

    stub = JwksStub()
    try:
        h = host("--issuer", stub.issuer_arg(), issuer=False)
        token = stub.token("alice", iat_offset=600)
        assert "nbf" not in claims(token)
        _, r = connect(client, h, token)
        assert_gw(r["error"], "GW-A014", "unauthenticated", what=CLOCK_SKEW_WHAT, fix=CLOCK_SKEW_FIX)
        assert "expired" not in r["error"]
        # control: the same IdP's token issued now is accepted
        _, r = connect(client, h, stub.token("alice"))
        assert r["ok"], r
    finally:
        stub.close()


def test_a003_expired_token_still_says_expired(host, client):
    from jwks_stub import JwksStub

    stub = JwksStub()
    try:
        h = host("--issuer", stub.issuer_arg(), issuer=False)
        _, r = connect(client, h, stub.token("alice", lifetime=60, iat_offset=-600))
        assert_gw(r["error"], "GW-A003", "unauthenticated")
        assert "the token has expired" in r["error"] and "not valid yet" not in r["error"]
    finally:
        stub.close()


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
    # query('...') is refused for running SQL from a string before its contents are looked at (B6).
    what = None if sql.startswith("SELECT * FROM query(") else (
        "the " + ("authorization" if "authorize" in sql else "authentication") + " callback is called by quack only")
    assert_gw(r["error"], "GW-A011", "forbidden", what=what)
    assert principals(h) == before


def test_client_cannot_call_authn_through_a_view_or_macro(host, client, keycloak):
    """A view or macro whose body calls the callback cannot be created, by any principal (B6 deny by
    kind walks CREATE bodies). One the host created itself still refuses when a client calls it."""
    h = host()
    c, _ = connect(client, h, keycloak.token("gwadmin"))
    for setup in [f"CREATE VIEW v_auth AS SELECT {AUTHN}('forged-id', 'Bearer x', 'guess') AS b",
                  f"CREATE MACRO m_auth(a, b, c) AS {AUTHN}(a, b, c)"]:
        r = c.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(setup))
        assert_gw(r["error"], "GW-A011", "forbidden", what="the authentication callback is called by quack only")
    h.query(f"CREATE VIEW v_auth AS SELECT {AUTHN}('forged-id', 'Bearer x', 'guess') AS b")
    r = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT * FROM v_auth')")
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
    admin, _ = connect(client, h, keycloak.token("gwadmin"))
    for sql in ["SET GLOBAL quack_authorization_function = 'quack_nop_authorization'",
                "SET enable_profiling = 'json'", "SET GLOBAL enable_logging = false", "RESET enable_logging"]:
        for who in (c, admin):
            # SET/RESET are refused by kind for every principal (B6); the lock is the second line.
            r = who.query("SELECT * FROM quack_query_by_name('gw', %s)" % sql_str(sql))
            assert_gw(r["error"], "GW-A011", "forbidden")
    # the lock itself, from a connection that skips authz (the host's own)
    with pytest.raises(RuntimeError, match="the configuration has been locked"):
        h.query("SET GLOBAL quack_authorization_function = 'quack_nop_authorization'")


def test_start_refuses_when_callbacks_are_not_ours(host):
    h = host(env={"QUACK_OAUTH_TEST_SABOTAGE_START": "1"}, expect_start=False)
    assert h.start_line.startswith("FAILED ")
    # review F8: the operator learns which check failed
    assert_gw(json.loads(h.start_line[len("FAILED "):]), "GW-A020", "unavailable",
              what="quack_authorization_function is not the gateway's")
    assert any(a["event"] == "serving_refused" and a["error_id"] == "GW-A020" for a in h.audit())


CONFIG_FIX = "Fix the gateway's quack listener settings (listen.quack) and start it again."


def test_start_on_a_port_in_use_reports_quacks_error(host):
    """Review F8: an ordinary 'port in use' is a configuration problem with quack's own reason, not an
    'Internal' error; it goes through the same refusal path (audited)."""
    import socket

    # A plain listener (no SO_REUSEPORT) on both loopback families of one port. A second quack server
    # would share the port with a first one: quack's httplib listener sets SO_REUSEPORT.
    v4 = socket.socket(socket.AF_INET)
    v4.bind(("127.0.0.1", 0))
    port = v4.getsockname()[1]
    v4.listen(1)
    v6 = socket.socket(socket.AF_INET6)
    try:
        v6.bind(("::1", port))
        v6.listen(1)
    except OSError:
        pass
    try:
        h = host("--listen", f"quack:localhost:{port}", expect_start=False)
    finally:
        v4.close()
        v6.close()
    assert h.start_line.startswith("FAILED "), h.start_line
    text = json.loads(h.start_line[len("FAILED "):])
    prefix = "GW-A020 unavailable: the gateway could not start quack: "
    assert text.startswith(prefix), text
    assert text.endswith(" - " + CONFIG_FIX), text
    reason = text[len(prefix):-len(" - " + CONFIG_FIX)]
    assert reason.strip(), text
    refused = [a for a in h.audit() if a["event"] == "serving_refused"]
    assert refused and refused[0]["detail"].startswith("quack_serve failed: "), h.audit()


def test_start_without_tls_on_a_public_address_is_a_configuration_error(host):
    h = host("--listen", "quack:0.0.0.0:0", expect_start=False)
    assert h.start_line.startswith("FAILED "), h.start_line
    assert_gw(json.loads(h.start_line[len("FAILED "):]), "GW-A020", "unavailable",
              what="quack may listen on a non-loopback address only with TLS (listen.quack.tls)", fix=CONFIG_FIX)
    assert any(a["event"] == "serving_refused" for a in h.audit()), h.audit()


def test_start_refuses_when_quack_is_not_loaded(host):
    """§8: quack is a LOADed extension; a host that did not load it refuses to serve (GW-A020)."""
    h = host("--no-quack", expect_start=False)
    assert h.start_line.startswith("FAILED "), h.start_line
    assert_gw(json.loads(h.start_line[len("FAILED "):]), "GW-A020", "unavailable", what="quack is not loaded")


def test_a_quack_file_that_does_not_match_its_pin_is_refused(host, tmp_path):
    """P27 / I9: the test host LOADs only the release file whose SHA-256 is compiled in."""
    tampered = tmp_path / "quack.duckdb_extension"
    data = bytearray(QUACK_EXTENSION.read_bytes())
    data[len(data) // 2] ^= 0x01
    tampered.write_bytes(bytes(data))
    h = host("--quack-extension", str(tampered), expect_start=False)
    assert h.start_line.startswith("FAILED "), h.start_line
    assert "does not match its pin" in json.loads(h.start_line[len("FAILED "):])


def test_quack_is_loaded_from_the_release_file_not_linked(host, client, keycloak):
    """P27: quack runs from DuckDB's signed release file; the host links none of quack's code."""
    h = host()
    rows = h.query("SELECT extension_version, install_mode FROM duckdb_extensions() WHERE extension_name = 'quack'")
    assert rows and rows[0][0].startswith("3bc63c0"), rows
    assert rows[0][1] != "STATICALLY_LINKED", rows
    if not WINDOWS and shutil.which("nm"):
        symbols = subprocess.run(["nm", "-C", str(HOST_BIN)], capture_output=True, text=True, check=True).stdout
        for name in ("QuackServer::", "QuackStorageExtensionInfo::", "QuackConnection::", "QuackClient::"):
            assert name not in symbols, f"{name} is linked into the host"
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    assert whoami(c) == keycloak.principal(keycloak.token("alice"))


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
    assert any(a["event"] == "serving_stopped" and a["detail"] == "forced stop (test)" for a in h.audit())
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
    # every log type is on, so quack's authn statement is in the query log (parameters are not)
    query_log = h.query("SELECT message FROM duckdb_logs WHERE type = 'QueryLog'")
    assert any("quack_oauth_server_authenticate" in row[0] for row in query_log), "authn is in the QueryLog"
    hmacs = {a["session_hmac"] for a in h.audit() if a["session_hmac"]}
    # erpl-gateway G7: authz records carry the statement's SHA-256, also 64 hex digits (the exact-token
    # scan below covers that field too)
    hmacs |= {a["sql_sha256"] for a in h.audit() if a.get("sql_sha256")}
    for name, value in surfaces.items():
        text = value if isinstance(value, str) else json.dumps(value)
        path = tmp_path / f"surface-{name}.txt"
        path.write_text(text)
        assert h.ok(f"scan-token {path}") == "absent", f"the server token leaked into {name}"
        jwt_leaked = jwt in text  # never put the token itself into an assertion message
        assert not jwt_leaked, f"the client token leaked into {name}"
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
    h.ok("arm authn.before_admit 2")  # both connects are inside authn at the same time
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
    h.ok("arm authn.before_admit 2")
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
    # review F9: the fix names the setting that applies, not identity.max_sessions
    assert_gw(r["error"], "GW-A009", "unavailable", what="this principal is at its session limit",
              fix="Close one of your other sessions, or ask the admin to raise "
                  "`identity.max_sessions_per_principal`.")
    _, r = connect(client, h, keycloak.token("bob"))
    assert r["ok"], "another principal is not affected"


def test_a_session_quack_dropped_mid_sap_call_keeps_its_slot_until_the_call_ends(host, client, keycloak):
    """Review F2 (I6/I7): quack drops a connection (DISCONNECT, lease loss) while its statement, and so
    the execution guard around a SAP call, still runs. The registry must keep counting the slot until
    the call has drained, or repeated disconnects let one principal run more SAP calls than its cap."""
    h = host("--max-per-principal", "1", "--sweep-ms", "200")
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    h.ok("arm sap.call 0")
    wait = c.send_async({"op": "query", "sql": "SELECT * FROM gw.gwtest.sap(1)"})
    assert h.ok("wait sap.call 1 30000") == ""
    assert h.ok("disconnect-sessions") == "ok"
    assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
    time.sleep(6)  # past the bind grace (max(2 x sweep interval, 5 s)): the sweeper has seen it gone
    assert [s["state"] for s in h.sessions()] == ["TERMINATING"], h.sessions()
    _, r = connect(client, h, keycloak.token("alice"))
    assert not r["ok"], "the running SAP call still holds alice's only slot"
    assert "GW-A009" in r["error"], r
    h.ok("release sap.call")
    wait(30)
    assert h.wait_for(lambda: h.sessions() == [], timeout=10), h.sessions()
    _, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r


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
    token = keycloak.token("gwadmin", client="erpl-gateway-short")  # raw SQL needs the admin role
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
    # §8: quack's own CANCEL ends the running statement ("Interrupted"); quack's generic error once the
    # session is gone (§6).
    assert "Interrupted: query was cancelled" in r["error"] or "Invalid connection id" in r["error"], r["error"]
    assert h.wait_for(lambda: h.sessions() == [], timeout=10)
    assert any(a["event"] == "session_terminated" and a["detail"] == "expired" for a in h.audit())


def test_terminated_statement_is_interrupted_then_the_next_gets_a008_then_quack_drops_it(host, client, keycloak):
    """§8 / I6: the host ends a session with quack's own CANCEL_REQUEST, then DISCONNECT_MESSAGE. The
    running statement ends with quack's "Interrupted" text. With the teardown paused between the two
    messages, the next statement is refused by authz with GW-A008 (the registry fails closed first).
    After DISCONNECT quack no longer lists the session, and the client sees quack's generic error."""
    h = host("--sweep-ms", "600000")
    make_big(h)
    token = keycloak.token("gwadmin")  # raw SQL needs the admin role
    c, _ = connect(client, h, token)
    wait = c.send_async({"op": "stream", "sql": STREAM_SQL, "chunk": 2048, "pause_ms": 5, "max_s": 90})
    time.sleep(1.5)
    h.ok("arm sweeper.after_interrupt 0")
    h.ok("revoke " + keycloak.principal(token))
    assert h.ok("wait sweeper.after_interrupt 1 10000") == ""
    r = wait(60)
    assert not r["ok"] and r["rows"] < BIG_ROWS, r
    assert "Interrupted: query was cancelled" in r["error"], r["error"]
    r = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
    assert_gw(r["error"], "GW-A008", "unauthenticated")
    assert h.live_quack_sessions() == 1, "DISCONNECT is not sent yet"
    h.ok("release sweeper.after_interrupt")
    assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
    r = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
    assert not r["ok"]
    assert "GW-A008" not in r["error"], "after removal the client sees quack's generic error (accepted, §6)"
    assert h.wait_for(lambda: h.sessions() == [], timeout=10)
    assert any(a["event"] == "session_terminated" and a["detail"] == "revoked" for a in h.audit())


def test_idle_terminated_session_disappears_from_quack(host, client, keycloak):
    """§8 / I6: a session with no statement running is dropped by the same two messages."""
    h = host()
    token = keycloak.token("alice")
    c, _ = connect(client, h, token)
    whoami(c)
    assert h.live_quack_sessions() == 1
    h.ok("revoke " + keycloak.principal(token))
    assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
    assert h.wait_for(lambda: h.sessions() == [], timeout=10)
    r = c.query("SELECT * FROM gw.gwtest.whoami()")
    assert not r["ok"]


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


def test_a_client_that_stopped_heartbeating_is_reaped_by_the_idle_timeout(host, client, keycloak):
    """§8: a loaded quack exposes no lease state (LeaseExpiredLocked is unreachable) and checks a lease
    only when a message arrives, so a client that went silent is reaped by the registry's idle timeout
    (no statement through authz for idle_timeout_s), and quack then drops it."""
    h = host("--idle-timeout-s", "3", "--sweep-ms", "500")
    c, _ = connect(client, h, keycloak.token("alice"), heartbeat=2)
    whoami(c)
    c.pause()  # no more heartbeats from this client
    try:
        assert h.wait_for(lambda: h.sessions() == [], timeout=20)
        assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
        assert any(a["event"] == "session_terminated" and a["detail"] == "idle" for a in h.audit())
    finally:
        c.resume()


def test_sweep_during_authn_before_admission_leaves_nothing_behind(host, client, keycloak):
    """Nothing is reserved before the token is verified, so a sweep during authn finds nothing to
    reap, and the connect then succeeds."""
    h = host("--sweep-ms", "300")
    h.ok("arm authn.before_admit 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.before_admit 1 30000") == ""
    time.sleep(1.0)  # several sweeps
    assert h.sessions() == []
    h.ok("release authn.before_admit")
    assert wait()["ok"]
    assert [s["state"] for s in h.sessions()] == ["BOUND"]


def test_sweep_during_authn_after_bind_leaves_no_unbound_live_session(host, client, keycloak):
    h = host("--sweep-ms", "300")
    h.ok("arm authn.after_bind 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.after_bind 1 30000") == ""
    # the BOUND entry is not live in quack yet; once older than the bind grace (max(2 x interval, 5 s),
    # crew F4) it is reaped
    time.sleep(5.6)
    h.ok("release authn.after_bind")
    r = wait()
    # quack then inserts a session with no registry entry: any statement gets A012, and the next sweep
    # disconnects the orphan.
    if r["ok"]:
        q = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
        assert not q["ok"]
    assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
    assert h.sessions() == []


def test_a_session_whose_authn_was_slow_is_not_reaped_before_quack_lists_it(host, client, keycloak):
    """Crew F4: authn binds before quack inserts the session. A slow audit sink or a busy scheduler can
    hold authn past one sweep interval; the session must survive that and work."""
    h = host()  # default sweep interval, 1 s
    h.ok("arm authn.after_bind 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.after_bind 1 30000") == ""
    time.sleep(2.5)  # past two sweep intervals, so a tick surely sees the entry older than one
    h.ok("release authn.after_bind")
    r = wait()
    assert r["ok"], r
    assert whoami(c).endswith("#" + claims(keycloak.token("alice"))["sub"])
    time.sleep(1.5)  # more sweeps: still one live, BOUND session
    assert [s["state"] for s in h.sessions()] == ["BOUND"]
    assert h.live_quack_sessions() == 1
    assert whoami(c)


@pytest.mark.parametrize("sweep", [True, False])
def test_statement_on_a_session_revoked_during_authn_gets_a008(host, client, keycloak, sweep):
    """A session revoked between bind and quack's insert is TERMINATING: its statements are refused with
    GW-A008 (§8: a terminating session answers "the session ended", no longer GW-A012). The revoke wakes the
    sweeper. If its tick came before quack's insert, it erased the entry, and the statement got GW-A012."""
    h = host("--sweep-ms", "600000")
    h.ok("arm authn.after_bind 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    assert h.ok("wait authn.after_bind 1 30000") == ""
    h.ok("revoke " + keycloak.principal(keycloak.token("alice")))  # entry -> TERMINATING before quack inserts
    if sweep:
        h.ok("sweep")  # a whole tick while quack does not list the connection
    h.ok("release authn.after_bind")
    r = wait()
    if r["ok"]:
        q = c.query("SELECT * FROM quack_query_by_name('gw', 'SELECT 1')")
        assert_gw(q["error"], "GW-A008", "unauthenticated")
    else:
        assert_gw(r["error"], "GW-A008", "unauthenticated")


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


# --- security crew on #29: admission, revocation horizon, lifecycle, profiling ------------------


def forged_token(keycloak, sub, kid="forged-kid"):
    """A well-formed RS256 token for a trusted issuer and audience, signed by nobody we trust."""
    now = int(time.time())
    head = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    body = b64url(json.dumps({"iss": claims(keycloak.token("alice"))["iss"], "aud": AUDIENCE, "sub": sub,
                              "iat": now, "exp": now + 300}).encode())
    return f"{head}.{body}.{b64url(b'x' * 256)}"


def test_forged_tokens_never_take_a_slot_and_a_jwks_fetch_blocks_nobody_for_long(host, client, keycloak):
    """F6: verify first, then admit. A JWKS fetch runs outside the issuer lock: while one is stuck,
    other connects that need keys wait at most jwks_wait_ms (GW-A015), and nothing is reserved."""
    h = host("--jwks-wait-ms", "1500")
    h.ok("arm jwks.fetch 0")
    first = client()
    stuck = first.send_async({"op": "attach", "uri": h.uri, "token": forged_token(keycloak, "victim"), "alias": "gw"})
    assert h.ok("wait jwks.fetch 1 30000") == ""
    waits = []
    for i in range(4):
        c = client()
        t0 = time.time()
        r = c.attach(h.uri, forged_token(keycloak, f"forged-{i}"))
        waits.append(time.time() - t0)
        assert_gw(r["error"], "GW-A015", "unavailable")
    t0 = time.time()
    r = client().attach(h.uri, keycloak.token("alice"))
    waits.append(time.time() - t0)
    assert_gw(r["error"], "GW-A015", "unavailable")  # the keys are not there yet either
    assert max(waits) < 6, waits
    assert h.sessions() == []
    h.ok("release jwks.fetch")
    # F10: one deadline per connect: the stuck connect's jwks_wait_ms ran out while its fetch was held,
    # so its HTTP call is not even made (was: the fetch ran late and the forgery failed with GW-A002)
    assert_gw(stuck()["error"], "GW-A015", "unavailable")
    deadline = time.time() + 10
    while True:  # the JWKS fetch budget (one per 2 s) may refuse the very next fetch
        c, r = connect(client, h, keycloak.token("alice"))
        if r["ok"] or time.time() > deadline:
            break
        assert_gw(r["error"], "GW-A015", "unavailable")
        time.sleep(0.5)
    assert r["ok"], r
    assert [s["state"] for s in h.sessions()] == ["BOUND"]


def test_revoke_between_verify_and_admission_is_refused(host, client, keycloak):
    """F6: the revocation check runs inside the registry lock, against the verified iat."""
    h = host()
    token = keycloak.token("alice")
    who = keycloak.principal(token)
    time.sleep(1.1)  # the revocation comes strictly after the token's iat
    h.ok("arm authn.before_admit 0")
    c = client()
    wait = c.send_async({"op": "attach", "uri": h.uri, "token": token, "alias": "gw"})
    assert h.ok("wait authn.before_admit 1 30000") == ""
    h.ok("revoke " + who)
    h.ok("release authn.before_admit")
    assert_gw(wait()["error"], "GW-A008", "unauthenticated")
    assert h.sessions() == []


def test_token_lifetime_is_capped(host, client, keycloak):
    """F3: exp - iat <= max_token_lifetime_s, so a revocation is remembered as long as a token lives."""
    h = host("--max-token-lifetime-s", "60")
    _, r = connect(client, h, keycloak.token("alice"))  # Keycloak's default: 300 s
    # review F9: not "an identity provider this gateway does not trust"
    assert_gw(r["error"], "GW-A002", "unauthenticated",
              what="the token lives longer than this gateway accepts",
              fix="Ask the identity provider's admin to issue access tokens that live at most "
                  "`identity.max_token_lifetime_s`.")
    _, r = connect(client, h, keycloak.token("alice", client="erpl-gateway-short"))  # 12 s
    assert r["ok"], r


def test_tokens_issued_before_the_gateway_started_are_refused(host, client, keycloak):
    """F3: revocations live in memory, so a restart must not bring back a revoked token."""
    token = keycloak.token("alice")
    time.sleep(1.1)
    h = host()
    _, r = connect(client, h, token)
    # past the restart window (skew 0 here): an old token needs a fresh sign-in
    assert_gw(r["error"], "GW-A003", "unauthenticated", what="the token was issued before the gateway started")
    assert any(a["detail"] == "token issued before the gateway started" for a in h.audit()), h.audit()
    _, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r


def test_a_full_revocation_list_refuses_authentication(host, client, keycloak):
    h = host("--max-revocations", "1")
    h.ok(f"revoke {keycloak.issuer}#someone-1")
    h.ok(f"revoke {keycloak.issuer}#someone-2")  # an admin's revoke is never refused
    _, r = connect(client, h, keycloak.token("alice"))
    assert_gw(r["error"], "GW-A009", "unavailable", what="the gateway's revocation list is full",
              fix="Try again later, or ask the gateway admin to check the revocations "
                  "(`identity.max_revocations`).")
    assert any(a["detail"] == "revocation list full" for a in h.audit()), h.audit()


def test_forced_server_removal_waits_for_the_tick_and_is_noticed(host, client, keycloak):
    """F4: every StopServer goes through the host under tick_mu, so a tick never dereferences a server
    that was freed between ListServers and the use."""
    h = host("--sweep-ms", "600000")  # only our explicit ticks
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    h.ok("arm tick.after_list 0")
    # `sweep` would block the command loop; a revoke wakes the background sweeper instead.
    h.ok(f"revoke {keycloak.issuer}#nobody")
    assert h.ok("wait tick.after_list 1 30000") == ""
    h.ok("force-stop-async")
    time.sleep(0.5)
    assert h.ok("force-stop-result") == "pending", "the stop must wait for the tick in progress"
    h.ok("release tick.after_list")
    assert h.wait_for(lambda: h.ok("force-stop-result") == "stopped", timeout=10)
    h.ok("sweep")
    assert h.ok("serving") == "false"
    assert any(a["event"] == "serving_stopped" for a in h.audit())


def test_revoke_racing_an_authorized_prepare_makes_no_sap_call(host, client, keycloak):
    """F7 / I6: a statement that passed authz just before a revoke is stopped at the SAP call by the
    execution-time guard (GW-A008) and makes no SAP call."""
    h = host()
    token = keycloak.token("gwadmin")
    c, r = connect(client, h, token)
    assert r["ok"], r
    h.ok("arm authz.before_return 0")
    wait = c.send_async({"op": "query", "sql": "SELECT * FROM quack_query_by_name('gw', 'SELECT gw_test_sap_call(1)')"})
    assert h.ok("wait authz.before_return 1 30000") == ""
    h.ok("revoke " + keycloak.principal(token))
    h.ok("release authz.before_return")
    r = wait()
    assert not r["ok"], r
    assert "GW-A008" in r["error"] or "Interrupted" in r["error"] or "Invalid connection id" in r["error"], r
    assert h.ok("sapcalls") == "0"


@pytest.mark.parametrize("point", ["authz.before_return", "authz.after_recheck"])
@pytest.mark.parametrize("sql", [
    "SELECT 42 AS answer",
    "INSERT INTO race_target VALUES (1)",
    "UPDATE race_target SET v = v + 1",
])
def test_revoke_racing_authorized_admin_sql_runs_nothing(host, client, keycloak, sql, point):
    """Review F3 / I6: plain admin SQL calls no guarded function, so nothing at execution time saw the
    revoke. Authz must re-check the session after its call-outs (revoke at authz.before_return), and the
    bound-plan guard must refuse a plan on a session that is no longer BOUND (revoke after that
    re-check, at authz.after_recheck). The termination messages are held back, so quack's CANCEL
    cannot stop the statement first."""
    h = host("--sweep-ms", "600000")
    h.query("CREATE TABLE race_target AS SELECT 0 AS v")
    token = keycloak.token("gwadmin")
    c, r = connect(client, h, token)
    assert r["ok"], r
    h.ok("arm cleanup.before_destroy 0")
    h.ok(f"arm {point} 0")
    wait = c.send_async({"op": "query", "sql": "SELECT * FROM quack_query_by_name('gw', %s)"
                         % ("'" + sql.replace("'", "''") + "'")})
    assert h.ok(f"wait {point} 1 30000") == ""
    h.ok("revoke " + keycloak.principal(token))
    h.ok(f"release {point}")
    r = wait()
    h.ok("release cleanup.before_destroy")
    assert not r["ok"], f"{sql} ran on a revoked session: {r}"
    assert_gw(r["error"], "GW-A008", "unauthenticated")
    assert h.query("SELECT count(*), sum(v) FROM race_target") == [["1", "0"]], "no mutation"


def test_authn_refuses_to_run_with_profiling_on(host, client, keycloak, tmp_path):
    """F11: a profiling callback registered after Start would profile quack's authn connection; the
    authn function refuses to run profiled (GW-A020) and nothing reaches the profile files."""
    profiles = tmp_path / "late"
    profiles.mkdir()
    h = host("--late-profiling", str(profiles))
    _, r = connect(client, h, keycloak.token("alice"))
    assert_gw(r["error"], "GW-A020", "unavailable", what="profiling is on for quack's authentication connection")
    assert h.sessions() == []
    for p in profiles.glob("*.json"):
        path = tmp_path / "scan.txt"
        path.write_text(p.read_text())
        assert h.ok(f"scan-token {path}") == "absent"


# --- second security crew (F3, F4, F7, F8) -----------------------------------------------------------


def test_a_server_replaced_at_the_same_uri_is_noticed(host, client, keycloak):
    """F3 (§8): the sweeper identifies its quack server by instance, not by URI: a sentinel connection
    the host opened through quack's protocol with a one-time secret, which only that server instance
    lists. A stop and re-create at the same URI (quack's own SQL) is noticed and stopped."""
    h = host("--sweep-ms", "600000")
    _, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r
    h.ok("replace-server")
    h.ok("sweep")
    assert h.ok("serving") == "false"
    assert h.query("SELECT count(*) FROM quack_server_list()") == [["0"]], "the impostor is stopped too"
    assert any(a["event"] == "serving_stopped" and a["error_id"] == "GW-A020"
               and a["detail"] == "the quack server was replaced" for a in h.audit()), h.audit()


def test_clock_skew_widens_the_start_floor(host, client, keycloak):
    """F4: authn accepts an iat up to clock_skew_s ahead, so a token counts as issued before the start
    until its iat is past start + skew."""
    h = host("--clock-skew-s", "4")
    _, r = connect(client, h, keycloak.token("alice"))
    assert "GW-A016 unavailable: the gateway restarted recently" in r["error"], r
    assert any(a["detail"] == "token issued before the gateway started" for a in h.audit()), h.audit()
    time.sleep(5.2)
    _, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r


def test_authz_with_an_unknown_id_is_audited(host, keycloak):
    """F7: an authz call for an id the registry does not know is refused and audited as such."""
    h = host()
    with pytest.raises(RuntimeError) as e:
        h.query("SELECT quack_oauth_server_authorize('no-such-connection', 'SELECT 1')")
    assert_gw(str(e.value), "GW-A012", "unauthenticated")
    denied = [a for a in h.audit() if a["event"] == "authz_denied"]
    assert [(a["error_id"], a["detail"]) for a in denied] == [("GW-A012", "unknown connection id")], denied
    assert len(denied[0]["session_hmac"]) == 64


def test_session_teardown_never_holds_the_tick_lock(host, client, keycloak):
    """F8 (§8): the termination messages (quack's CANCEL joins the statement's producer, possibly mid SAP
    call) are sent outside tick_mu: by the cleanup worker, or inline by the sweeper once the worker's
    queue is full. StopQuackServer is never stalled behind them."""
    h = host("--max-sessions", "4", "--teardown-queue", "1", "--idle-timeout-s", "1", "--sweep-ms", "300")
    h.ok("arm cleanup.before_destroy 0")
    h.ok("arm teardown.inline 0")
    for n in range(1, 4):  # 1: parked in the worker, 2: queued (the queue holds 1), 3: inline
        _, r = connect(client, h, keycloak.token("alice"))
        assert r["ok"], r
        assert h.wait_for(lambda: [s["state"] for s in h.sessions()] == ["TERMINATING"] * n, timeout=15), h.sessions()
    assert h.ok("wait cleanup.before_destroy 1 30000") == ""
    assert h.ok("wait teardown.inline 1 30000") == ""
    assert h.cmd("force-stop", timeout=10) == "OK stopped"
    h.ok("release teardown.inline")
    h.ok("release cleanup.before_destroy")


def test_the_sentinel_is_no_client_session(host, client, keycloak):
    """F3 (§8): quack lists the sentinel, the registry does not, and it never counts as a session."""
    h = host()
    assert h.sessions() == []
    assert h.live_quack_sessions() == 0
    assert int(h.query("SELECT count(*) FROM quack_active_connections()")[0][0]) == 1
    c, _ = connect(client, h, keycloak.token("alice"))
    assert h.live_quack_sessions() == 1
    assert len(h.sessions()) == 1


# --- concurrency crew F10: one JWKS deadline, verification outside the issuer lock -------------------


class Blackhole:
    """A JWKS endpoint that accepts connections and never answers."""

    def __init__(self):
        import socket

        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.closed:
            try:
                conn, _ = self.sock.accept()
                self.conns.append(conn)
            except OSError:
                return

    def close(self):
        self.closed = True
        for c in self.conns:
            c.close()
        self.sock.close()


def test_a_stuck_jwks_endpoint_costs_a_connect_at_most_jwks_wait_ms(host, client, keycloak):
    """F10: one deadline for the whole connect: the JWKS HTTP call is bounded by jwks_wait_ms too, not
    only the wait for someone else's fetch."""
    hole = Blackhole()
    try:
        issuer = f"{claims(keycloak.token('alice'))['iss']}|{AUDIENCE}|http://127.0.0.1:{hole.port}/jwks"
        h = host("--issuer", issuer, "--jwks-wait-ms", "2000", issuer=False)
        t0 = time.time()
        r = client().attach(h.uri, keycloak.token("alice"))
        took = time.time() - t0
        assert_gw(r["error"], "GW-A015", "unavailable")
        assert took < 4.5, took
        assert h.sessions() == []
    finally:
        hole.close()


def test_signature_verification_runs_outside_the_issuer_lock(host, client, keycloak):
    """F10: with the issuer's keys cached, two connects verify their signatures at the same time."""
    h = host()
    c, r = connect(client, h, keycloak.token("alice"))  # warms the JWKS cache
    assert r["ok"], r
    # The point releases itself only once two connects are inside verification together: with the
    # issuer lock held across verification, the second never gets there and neither connect returns.
    h.ok("arm jwks.verify 2")
    a, b = client(), client()
    wa = a.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("alice"), "alias": "gw"})
    wb = b.send_async({"op": "attach", "uri": h.uri, "token": keycloak.token("bob"), "alias": "gw"})
    try:
        ra, rb = wa(timeout=15), wb(timeout=15)
    except TimeoutError:
        ra = rb = None
    h.ok("release jwks.verify")  # never leave a connect parked, whatever happened
    assert ra is not None, "the second connect could not verify while the first was verifying"
    assert ra["ok"] and rb["ok"], (ra, rb)


# --- second-opinion review F5/F6: JWKS key rotation and a slow JWKS endpoint ------------------------


def test_same_kid_key_rotation_refreshes_the_jwks(host, client, keycloak):
    """Review F5: an identity provider that rotates the key material under the same kid. Once the
    refresh throttle (30 s per kid) allows it, a token signed with the new key must refresh the JWKS
    and be accepted; forged signatures must not refresh it again within the throttle."""
    from jwks_stub import JwksStub

    stub = JwksStub()
    try:
        h = host("--issuer", stub.issuer_arg(), issuer=False)
        _, r = connect(client, h, stub.token("alice"))
        assert r["ok"], r
        assert stub.fetches == 1
        old_key = stub.key
        stub.rotate()
        time.sleep(31)  # past the per-kid refresh throttle
        _, r = connect(client, h, stub.token("alice"))
        assert r["ok"], f"a same-kid rotation must refresh the cached keys: {r}"
        assert stub.fetches == 2
        for _ in range(3):  # tokens with a stale (or forged) signature: refused, no fetch storm
            _, r = connect(client, h, stub.token("mallory", sign_with=old_key))
            assert_gw(r["error"], "GW-A002", "unauthenticated")
        assert stub.fetches == 2
    finally:
        stub.close()


def test_a_trickling_jwks_endpoint_costs_a_connect_at_most_jwks_wait_ms(host, client, keycloak):
    """Review F6: jwks_wait_ms is a total deadline. An endpoint that sends one byte at a time, each
    within any per-read timeout, must not keep the fetch (and the issuer's single flight) open."""
    from jwks_stub import JwksStub

    stub = JwksStub()
    stub.trickle = True
    try:
        h = host("--issuer", stub.issuer_arg(), "--jwks-wait-ms", "2000", issuer=False)
        t0 = time.time()
        r = client().attach(h.uri, stub.token("alice"))
        took = time.time() - t0
        assert_gw(r["error"], "GW-A015", "unavailable")
        assert took < 4.5, took
        # the single flight is free again: the next connect does not wait for the first fetch
        stub.trickle = False
        time.sleep(2.1)  # the global fetch budget (one per 2 s)
        _, r = connect(client, h, stub.token("alice"))
        assert r["ok"], r
        assert h.sessions() and [s["state"] for s in h.sessions()] == ["BOUND"]
    finally:
        stub.close()


# --- second-opinion review F7 / owner decision 2026-12-11: the restart window ----------------------


def test_the_restart_window_at_the_default_skew_says_when_to_retry(host, client, keycloak):
    """F7: with the default clock_skew_s (5 s), a token issued just after the start counts as issued
    before it. The client is told the gateway restarted and when a fresh sign-in will work (GW-A016),
    not that its sign-in expired, and the announced time is right."""
    h = host("--clock-skew-s", "-1")  # the library default
    _, r = connect(client, h, keycloak.token("alice"))
    err = r["error"]
    prefix = "GW-A016 unavailable: the gateway restarted recently - Try again in "
    assert prefix in err, err
    seconds = int(err.split(prefix, 1)[1].split(" ", 1)[0])
    assert 1 <= seconds <= 6, err
    assert f"Try again in {seconds} seconds with a fresh sign-in: run `erpl-gateway login <gateway>` and " \
           "ATTACH again." in err, err
    assert any(a["event"] == "authn_denied" and a["error_id"] == "GW-A016" for a in h.audit()), h.audit()
    time.sleep(seconds)
    _, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r


# --- second-opinion review F9: revocations of principals no issuer could have ----------------------


def test_revoking_a_principal_of_no_configured_issuer_is_refused(host, keycloak):
    """F9: a typo must not take a revocation slot (enough of them lock out every sign-in)."""
    h = host("--max-revocations", "1")
    for bad in ["alice", "https://typo.example/realms/x#alice", f"{keycloak.issuer}#", "#alice"]:
        reply = h.cmd("revoke " + bad)
        assert reply.startswith("ERR ") and "is not a principal of a configured issuer" in reply, (bad, reply)
    assert h.ok(f"revoke {keycloak.issuer}#nobody") == "0"
    assert not any(a["event"] == "identity_revoked" and a["principal"] in ("alice", "#alice") for a in h.audit())


# --- second-opinion review F4 / owner decision 2026-12-11: termination that cannot be delivered -----


class PoolFlood:
    """Keeps quack's HTTP workers busy with half-sent requests (each holds a worker until quack's read
    timeout), reopening every one quack drops, so the host's own termination messages find no worker."""

    def __init__(self, port, sockets):
        import socket

        self.port, self.n, self.socket = port, sockets, socket
        self.stop = False
        self.conns = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _open(self):
        s = self.socket.create_connection(("localhost", self.port), timeout=5)
        s.sendall(b"POST /quack HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n")
        s.setblocking(False)
        return s

    def _run(self):
        while not self.stop:
            alive = []
            for s in self.conns:
                try:
                    if s.recv(1) == b"":
                        s.close()
                        continue
                except BlockingIOError:
                    pass
                except OSError:
                    s.close()
                    continue
                alive.append(s)
            self.conns = alive
            while len(self.conns) < self.n and not self.stop:
                try:
                    self.conns.append(self._open())
                except OSError:
                    break
            time.sleep(0.05)
        for s in self.conns:
            s.close()

    def close(self):
        self.stop = True
        self.thread.join(10)


def test_undeliverable_termination_alerts_and_keeps_retrying(host, client, keycloak):
    """F4 (owner decision 2026-12-11: never stop serving for this). With quack's worker pool saturated,
    the host cannot deliver CANCEL/DISCONNECT for a revoked session. The session stays TERMINATING
    (authz refuses it, I6 fail closed), the host keeps retrying on every tick, and raises an alert: a
    termination_undelivered audit event per failed attempt, escalating from warning to critical, and a
    counter. Once workers are free again the session is terminated."""
    h = host("--max-sessions", "1", "--sweep-ms", "300", "--self-message-timeout-s", "1")
    token = keycloak.token("alice")
    c, r = connect(client, h, token)
    assert r["ok"], r
    port = int(h.uri.rsplit(":", 1)[1])
    flood = PoolFlood(port, 80)  # quack's pool is 2 x max_sessions + 32 = 34 workers
    try:
        time.sleep(1)
        h.ok("revoke " + keycloak.principal(token))

        def undelivered():
            return [a for a in h.audit() if a["event"] == "termination_undelivered"]

        assert h.wait_for(lambda: any(a.get("severity") == "critical" for a in undelivered()), timeout=60), \
            undelivered()
        events = undelivered()
        assert events[0]["severity"] == "warning", events
        assert all(a["error_id"] == "GW-A008" and a["principal"] for a in events), events
        assert "attempt 1;" in events[0]["detail"], events
        metrics = json.loads(h.ok("metrics"))
        assert metrics["termination_undelivered_total"] >= 3, metrics
        assert metrics["sessions_undelivered"] == 1, metrics
        assert h.ok("serving") == "true", "the owner decided: keep serving, alert instead"
        assert [s["state"] for s in h.sessions()] == ["TERMINATING"]
        n = len(events)
        assert h.wait_for(lambda: len(undelivered()) > n, timeout=30), "retries continue on every tick"
    finally:
        flood.close()
    assert h.wait_for(lambda: h.sessions() == [], timeout=60), h.sessions()
    assert h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=30)
    assert json.loads(h.ok("metrics"))["sessions_undelivered"] == 0
    assert any(a["event"] == "session_terminated" and a["detail"] == "revoked" for a in h.audit())


# --- JWKS prefetch (QuackOauthHost::PrefetchJwks) and the https requirement --------------------------


def prefetch(h, ms=5000):
    return json.loads(h.ok(f"prefetch {ms}"))


def test_prefetch_caches_keycloaks_keys(host, client, keycloak):
    """The gateway fetches every issuer's JWKS before announcing itself (G3)."""
    h = host()
    [r] = prefetch(h)
    assert r == {"issuer": keycloak.issuer, "jwks_uri": keycloak.jwks_uri, "ok": True, "kids": r["kids"], "error": ""}, r
    assert r["kids"] >= 2, r  # the realm's RS256 and ES256 signing keys; its encryption key is not cached
    c, r = connect(client, h, keycloak.token("alice"))
    assert r["ok"], r


def test_after_a_prefetch_connects_need_no_fetch(host, client, keycloak):
    from jwks_stub import JwksStub

    stub = JwksStub()
    try:
        h = host("--issuer", stub.issuer_arg(), issuer=False)
        [r] = prefetch(h)
        assert r["ok"] and r["kids"] == 1 and r["error"] == "", r
        assert stub.fetches == 1
        for user in ["alice", "bob"]:
            _, a = connect(client, h, stub.token(user))
            assert a["ok"], a
        assert stub.fetches == 1, "the connects used the prefetched key"
    finally:
        stub.close()


def test_prefetch_reports_each_issuer_on_its_own(host, keycloak):
    """One broken issuer does not hide the result of another; results come in configuration order."""
    from jwks_stub import JwksStub

    stub = JwksStub()
    stub.status = 500
    try:
        h = host("--issuer", keycloak.issuer_arg(), "--issuer", stub.issuer_arg(), issuer=False)
        kc, broken = prefetch(h)
        assert kc["issuer"] == keycloak.issuer and kc["ok"], kc
        assert broken["issuer"] == stub.issuer and not broken["ok"], broken
        assert broken["error"] == f"the JWKS endpoint {stub.jwks_uri} answered HTTP 500", broken
    finally:
        stub.close()


@pytest.mark.parametrize("body,error", [
    (b"<html>maintenance</html>", "is not a JWKS document"),
    (b'{"keys": []}', "is not a JWKS document"),
    (b'{"keys": [{"kid": "k", "kty": "RSA", "use": "sig", "alg": "RS256", "n": "xx", "e": "AQAB"}]}',
     "holds no usable signing key"),
])
def test_prefetch_refuses_a_broken_jwks_document(host, body, error):
    from jwks_stub import JwksStub

    stub = JwksStub()
    stub.body = body
    try:
        h = host("--issuer", stub.issuer_arg(), issuer=False)
        [r] = prefetch(h)
        assert not r["ok"] and r["kids"] == 0, r
        assert r["error"].startswith(f"the JWKS document from {stub.jwks_uri} ") and error in r["error"], r
    finally:
        stub.close()


def test_prefetch_of_an_unreachable_jwks_endpoint_fails_within_the_timeout(host, keycloak):
    hole = Blackhole()
    try:
        uri = f"http://127.0.0.1:{hole.port}/jwks"
        h = host("--issuer", f"https://unreachable.invalid|{AUDIENCE}|{uri}", issuer=False)
        t0 = time.time()
        [r] = prefetch(h, 1500)
        took = time.time() - t0
        assert not r["ok"], r
        assert r["error"] == f"the JWKS endpoint {uri} did not answer within 1500 ms", r
        assert took < 3.5, took
    finally:
        hole.close()
    # a port nobody listens on
    h = host("--issuer", f"https://closed.invalid|{AUDIENCE}|http://127.0.0.1:9/jwks", issuer=False)
    [r] = prefetch(h, 1500)
    assert not r["ok"] and r["error"].startswith("the JWKS endpoint http://127.0.0.1:9/jwks could not be reached"), r


@pytest.mark.parametrize("jwks_uri", ["http://idp.example.com/realms/x/certs", "ftp://localhost/jwks"])
def test_start_refuses_a_jwks_uri_that_is_not_https(host, jwks_uri):
    """Defence in depth (G3 checks too): JWKS over plain http only to a loopback host."""
    h = host("--issuer", f"https://idp.example.com|{AUDIENCE}|{jwks_uri}", issuer=False, expect_start=False)
    assert h.start_line.startswith("FAILED "), h.start_line
    text = json.loads(h.start_line[len("FAILED "):])
    assert f"jwks_uri {jwks_uri} must be https" in text, text


def test_plain_http_jwks_is_allowed_when_the_host_opts_out(host):
    h = host("--issuer", f"https://idp.example.com|{AUDIENCE}|http://idp.example.com/certs", "--jwks-allow-plain-http",
             issuer=False)
    assert h.start_line.startswith("LISTEN "), h.start_line
