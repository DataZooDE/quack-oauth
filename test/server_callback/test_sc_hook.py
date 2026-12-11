"""B7: host authorization hook (QuackOauthHost::RegisterAuthorizationHook).

§5 B7: a C++ host hook adds LIMIT and denies; the client sees both outcomes, with A-codes. Setup as
in B5/B6: the test-only static host (CreateServer), real Keycloak, stock DuckDB 2.0.1 + quack
client processes. The hooks are the test host's `--hook-*` stand-ins for the gateway's.
"""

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
