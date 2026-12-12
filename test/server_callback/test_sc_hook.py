"""B7: host authorization hook (QuackOauthHost::RegisterAuthorizationHook).

§5 B7: a C++ host hook adds LIMIT and denies; the client sees both outcomes, with A-codes. Setup as
in B5/B6: the test-only static host (CreateServer), real Keycloak, stock DuckDB 2.0.1 + quack
client processes. The hooks are the test host's `--hook-*` stand-ins for the gateway's.
"""

import json

import pytest

from conftest import assert_gw
from test_sc_authz import MARKER, POLICY, connect, raw, sapcalls, with_packs


def audit_detail(h, gw_id):
    return [a["detail"] for a in h.audit() if a["event"] == "authz_denied" and a["error_id"] == gw_id]


def test_hook_adds_limit(host, client, keycloak):
    h = with_packs(host, "--hook-limit", "demo.orders=2")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(10)")
    assert r["ok"] and len(r["rows"]) == 2, r
    assert sapcalls(h) == 2  # the limit reached the SAP side, not just the client
    r = raw(c, "SELECT id FROM demo.orders(10) ORDER BY id DESC LIMIT 5")  # already limited: untouched
    assert r["ok"] and len(r["rows"]) == 5, r


@pytest.mark.parametrize("gw_id,code", [("A005", "forbidden"), ("A006", "forbidden"), ("A011", "forbidden")])
def test_hook_denies_with_an_a_code(host, client, keycloak, gw_id, code):
    h = with_packs(host, "--hook-deny", f"orders(7)={gw_id}")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(7)")
    assert_gw(r["error"], f"GW-{gw_id}", code)
    assert "host hook" not in r["error"]  # the audit detail stays server-side
    assert audit_detail(h, f"GW-{gw_id}") == ["host hook: orders(7)"]
    assert sapcalls(h) == 0
    assert c.query("SELECT * FROM gw.demo.orders(3)")["ok"]  # other statements unaffected


@pytest.mark.parametrize("gw_id", ["A002", "A010", "A020"])
def test_a_hook_deny_with_a_non_authorization_code_is_clamped_to_a005(host, client, keycloak, gw_id):
    """Review F10: a hook can only deny with an authorization code (A005-A008, A011); anything else
    (token, server-token, not-serving codes) reaches the client as GW-A005 and the audit notes it."""
    h = with_packs(host, "--hook-deny", f"orders(7)={gw_id}")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(7)")
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert f"GW-{gw_id}" not in r["error"]
    assert audit_detail(h, "GW-A005") == [f"host hook: orders(7) (hook denied with GW-{gw_id}, clamped)"]
    assert sapcalls(h) == 0


def test_hook_runs_for_admins_too(host, client, keycloak):
    h = with_packs(host, "--hook-deny", "main.private=A005")
    admin = connect(client, h, keycloak.token("gwadmin"))
    r = raw(admin, "SELECT count(*) FROM main.private")
    assert_gw(r["error"], "GW-A005", "forbidden")


def test_both_outcomes_in_one_host(host, client, keycloak):
    h = with_packs(host, "--hook-limit", "demo.orders=1", "--hook-deny", "LIMIT 1=A005")
    c = connect(client, h, keycloak.token("alice"))
    # the second hook sees the first one's rewrite
    assert_gw(c.query("SELECT * FROM gw.demo.orders(4)")["error"], "GW-A005", "forbidden")
    assert sapcalls(h) == 0


@pytest.mark.parametrize(
    "rewrite",
    [
        "SELECT * FROM query('SELECT * FROM main.private')",  # deny by kind still applies
        "SELECT * FROM main.private",  # outside the non-admin grammar
        "SELECT * FROM demo.secret()",  # another tool than the one the policy allowed
        "SELECT * FROM demo.orders(1); SELECT 2",  # several statements
        "not sql at all",
    ],
)
def test_hook_rewrite_is_checked_again(host, client, keycloak, rewrite):
    h = with_packs(host, "--hook-rewrite", f"demo.orders={rewrite}")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(2)")
    assert_gw(r["error"], "GW-A006", "forbidden")
    assert MARKER not in r["error"]
    assert any(d.startswith("authorization hook rewrite rejected") for d in audit_detail(h, "GW-A006")), h.audit()
    assert sapcalls(h) == 0


def test_hook_that_throws_fails_closed(host, client, keycloak):
    h = with_packs(host, "--hook-throw", "demo.orders")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(2)")
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert "host hook failed" not in r["error"]
    assert audit_detail(h, "GW-A005") == ["authorization hook failed"]
    assert sapcalls(h) == 0


def test_introspection_is_not_passed_to_hooks(host, client, keycloak):
    """The pinned ATTACH introspection is already rewritten; a hook that denies everything with
    `duckdb_` in it must not break ATTACH."""
    h = with_packs(host, "--hook-deny", "duckdb_=A005")
    c = connect(client, h, keycloak.token("alice"))
    assert c.query("SELECT * FROM gw.demo.orders(1)")["ok"]


@pytest.mark.parametrize("method", ["sweep", "stop-quack", "stop", "register"])
def test_a_hook_cannot_reenter_the_host(host, client, keycloak, method):
    """F8: a hook runs on quack's request thread; calling host lifecycle or sweep methods from it
    could deadlock (tick_mu vs statement locks) or stop the server under the request. The host
    refuses the call, and the statement fails closed even if the hook swallows the error."""
    h = with_packs(host, "--hook-reenter", method)
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(2)")
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert audit_detail(h, "GW-A005") == ["authorization hook re-entered the host"]
    assert sapcalls(h) == 0
    assert h.ok("serving") == "true"
    h.ok("sweep")  # not wedged
    connect(client, h, keycloak.token("bob"))  # authn still works


# --- concurrency crew F5: G4 policy call-outs follow the hook rules ---------------------------------


def test_a_policy_call_that_throws_is_refused_with_a005(host, client, keycloak):
    h = with_packs(host, "--policy-admin", "throw")
    r = client().attach(h.uri, keycloak.token("alice"))
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert "policy store unavailable" not in r["error"]  # the failure stays server-side
    assert "policy call failed" in audit_detail(h, "GW-A005")
    assert sapcalls(h) == 0


def test_a_policy_call_that_re_enters_the_host_is_refused_with_a005(host, client, keycloak):
    h = with_packs(host, "--policy-admin", "sweep")
    r = client().attach(h.uri, keycloak.token("alice"))
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert "policy call re-entered the host" in audit_detail(h, "GW-A005")


# --- erpl-gateway G4 review F3/F4: hooks given at Start, and the statement kind ---------------------


def hook_log(h):
    """What the `--hook-record` hook saw, one {"kind", "admin", "pack", "tool"} per statement."""
    return json.loads(h.ok("hook-log"))


def test_a_hook_given_in_the_options_sees_the_first_statement(host, client, keycloak):
    """Review F4: QuackOauthHostOptions::authorization_hooks are installed before quack opens its port,
    so there is no window after Start in which a statement skips them. The very first client
    statement after LISTEN is consulted (the deterministic window check is host_test's [F4])."""
    h = with_packs(host, "--hook-record")
    assert hook_log(h) == []  # the host's own setup SQL is not client SQL
    c = connect(client, h, keycloak.token("alice"))
    assert c.query("SELECT * FROM gw.demo.orders(2)")["ok"]
    # the quack client wraps a query on an attached catalog in its own transaction: the first statement
    # the server sees is that BEGIN, and the hook was consulted for it
    tool = {"kind": "ToolCall", "admin": False, "pack": "demo", "tool": "orders"}
    tx = {"kind": "Transaction", "admin": False, "pack": "", "tool": ""}
    assert hook_log(h) == [tx, tool, tx]


def test_a_hook_given_in_the_options_denies_the_first_statement(host, client, keycloak):
    """Review F4: a deny hook given at Start is in force for the first statement, with no race."""
    h = with_packs(host, "--hook-deny-at-start", "orders(7)=A005")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(7)")
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert audit_detail(h, "GW-A005") == ["host hook: orders(7)"]
    assert sapcalls(h) == 0


def test_the_hook_sees_the_statement_kind(host, client, keycloak):
    """Review F3: QuackOauthAuthzContext::kind is the §3 grammar kind for non-admins (ToolCall or
    Transaction; Reject never reaches a hook) and Admin for admins, whose SQL skips the grammar."""
    h = with_packs(host, "--hook-record")
    alice = connect(client, h, keycloak.token("alice"))
    assert alice.query("SELECT * FROM gw.demo.orders(1)")["ok"]
    for sql in ["BEGIN TRANSACTION", "SELECT * FROM demo.orders(1)", "COMMIT", "ROLLBACK"]:
        r = raw(alice, sql)
        assert r["ok"] or sql == "ROLLBACK", (sql, r)  # ROLLBACK without a transaction may fail at run time
    assert_gw(raw(alice, "SELECT * FROM main.private")["error"], "GW-A006", "forbidden")  # Reject: no hook
    admin = connect(client, h, keycloak.token("gwadmin"))
    assert raw(admin, "SELECT count(*) FROM main.private")["ok"]
    assert raw(admin, "SELECT * FROM demo.orders(1)")["ok"]

    tool = {"kind": "ToolCall", "admin": False, "pack": "demo", "tool": "orders"}
    tx = {"kind": "Transaction", "admin": False, "pack": "", "tool": ""}
    adm = {"kind": "Admin", "admin": True, "pack": "", "tool": ""}
    log = hook_log(h)
    # the client's own BEGIN/COMMIT around the attached-catalog query, then the raw statements one by
    # one (the rejected SELECT never reaches a hook); an admin's tool call is Admin, without pack/tool
    assert log == [tx, tool, tx, tx, tool, tx, tx, adm, adm], json.dumps([e["kind"] for e in log])


# --- erpl-gateway G4: the tool call-out denies with its own text ------------------------------------


def test_a_tool_call_out_denial_reaches_the_client_verbatim(host, client, keycloak):
    """QuackOauthToolAnswer::Deny: the G4 policy alone decides and the client gets its own <what>
    with GW-A005; the detail stays in the audit log."""
    what = "the tool demo.orders needs the role sap-analyst"
    h = with_packs(host, "--tool-deny", f"demo.orders=A005:{what}")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(2)")
    assert_gw(r["error"], "GW-A005", "forbidden", what=what)
    assert "policy: custom" not in r["error"]
    assert audit_detail(h, "GW-A005") == ["policy: custom"]
    assert sapcalls(h) == 0


def test_a_bare_denied_from_the_tool_call_out_keeps_the_catalogue_text(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.secret()")  # registered, granted to nobody: a bare Denied
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert "the policy does not allow this tool for this principal" in r["error"]
    assert audit_detail(h, "GW-A005") == ["policy denies demo.secret"]


@pytest.mark.parametrize("gw_id", ["A002", "A010", "A020"])
def test_a_tool_call_out_denial_with_a_non_authorization_code_is_clamped_to_a005(host, client, keycloak, gw_id):
    what = "the tool demo.orders is switched off"
    h = with_packs(host, "--tool-deny", f"demo.orders={gw_id}:{what}")
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(2)")
    assert_gw(r["error"], "GW-A005", "forbidden", what=what)
    assert f"GW-{gw_id}" not in r["error"]
    assert audit_detail(h, "GW-A005") == [f"policy: custom (policy denied with GW-{gw_id}, clamped)"]
    assert sapcalls(h) == 0


def test_audit_allowed_records_every_statement_with_its_hash(host, client, keycloak):
    """erpl-gateway G7: with `audit_allowed`, every statement authorization lets through is an `authz_ok`
    record (principal, session HMAC, kind, object, SHA-256 of the text quack received), and refusals
    carry the same facts. The text itself is never in a record."""
    import hashlib

    def sha(sql):
        return hashlib.sha256(sql.encode()).hexdigest()

    h = with_packs(host, "--audit-allowed")
    alice = connect(client, h, keycloak.token("alice"))
    tool_sql = "SELECT * FROM demo.orders(3)"
    assert raw(alice, tool_sql)["ok"]
    refused_sql = "SELECT * FROM main.private"
    assert not raw(alice, refused_sql)["ok"]
    admin = connect(client, h, keycloak.token("gwadmin"))
    admin_sql = "SELECT count(*) AS n FROM main.private"
    assert raw(admin, admin_sql)["ok"]

    def records():
        return [a for a in h.audit() if a["event"] in ("authz_ok", "authz_denied", "introspection_rewritten")]
    h.wait_for(lambda: any(a.get("sql_sha256") == sha(admin_sql) for a in records()))
    by_hash = {a["sql_sha256"]: a for a in records() if a["event"] != "introspection_rewritten"}
    ok = by_hash[sha(tool_sql)]
    assert (ok["event"], ok["kind"], ok["object"]) == ("authz_ok", "tool_call", "demo.orders"), ok
    assert "#" in ok["principal"], ok
    assert len(ok["session_hmac"]) == 64 and ok["key_id"] == "test-k1", ok
    assert "gw-user" in ok["roles"], ok  # the roles the session was bound with
    signin = [a for a in h.audit() if a["event"] == "authn_ok" and a["session_hmac"] == ok["session_hmac"]]
    assert signin and signin[0]["roles"] == ok["roles"], signin
    denied = by_hash[sha(refused_sql)]
    assert denied["event"] == "authz_denied" and denied["error_id"] == "GW-A006", denied
    assert denied["session_hmac"] == ok["session_hmac"]  # the same session
    adm = by_hash[sha(admin_sql)]
    assert (adm["event"], adm["kind"], adm["object"]) == ("authz_ok", "admin", ""), adm
    assert adm["session_hmac"] != ok["session_hmac"]
    attach = [a for a in records() if a["event"] == "introspection_rewritten"]
    assert attach and all(a["kind"] == "introspection" and len(a["sql_sha256"]) == 64 for a in attach), attach
    text = h.audit_path.read_text()
    assert "main.private" not in text and "demo.orders(3)" not in text  # never the SQL text


def test_without_audit_allowed_only_refusals_are_audited(host, client, keycloak):
    h = with_packs(host)
    alice = connect(client, h, keycloak.token("alice"))
    assert raw(alice, "SELECT * FROM demo.orders(3)")["ok"]
    assert not raw(alice, "SELECT * FROM main.private")["ok"]
    h.wait_for(lambda: any(a["event"] == "authz_denied" for a in h.audit()))
    assert not [a for a in h.audit() if a["event"] == "authz_ok"]
