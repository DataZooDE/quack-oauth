"""B6: server-callback mode authorization (IDENTITY-CONTRACT I4, I5, §3).

Setup per §5 and §8: quack_oauth_test_host (quack LOADed from its pinned release file) with a G4 stand-in policy given
as `--tool pack.tool=role,...`; Keycloak is real; every client is a separate stock DuckDB 2.0.1
process with stock quack. alice/bob have gw-user, gwadmin has gw-admin.
"""

import json
import socket
import time

import pytest

from conftest import assert_gw, claims
from proxy import RecordingProxy

POLICY = ["--tool", "demo.orders=gw-user", "--tool", "demo.secret="]
MARKER = "do-not-leak-7f3a"


def connect(client, h, token, **kw):
    c = client()
    r = c.attach(h.uri, token, **kw)
    assert r["ok"], r
    return c


def raw(c, sql):
    """Sends `sql` verbatim to the server (quack_query_by_name)."""
    return c.query("SELECT * FROM quack_query_by_name('gw', %s)" % ("'" + sql.replace("'", "''") + "'"))


def with_packs(host, *extra):
    h = host(*POLICY, *extra)
    for sql in [
        "CREATE SCHEMA demo",
        "CREATE SCHEMA hr",
        f"CREATE TABLE hr.salaries AS SELECT '{MARKER}' AS s",
        f"CREATE TABLE main.private AS SELECT '{MARKER}' AS p",
        "CREATE MACRO demo.orders(n) AS TABLE SELECT range AS id, gw_test_sap_call(range) AS v FROM range(n)",
        "CREATE MACRO demo.secret() AS TABLE SELECT 42 AS x",
        "CREATE VIEW demo.v AS SELECT * FROM main.private",
    ]:
        h.query(sql)
    return h


def sapcalls(h):
    return int(h.ok("sapcalls"))


def authz_denials(h):
    return [(a["error_id"], a["detail"]) for a in h.audit() if a["event"] == "authz_denied"]


# --- §3: policy on pack tools ---------------------------------------------------------------------


def test_tool_call_allowed_by_policy(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.orders(3)")
    assert r["ok"] and [row[0] for row in r["rows"]] == ["0", "1", "2"], r
    r = raw(c, "SELECT id FROM demo.orders(5) WHERE id > 2 AND id IS NOT NULL ORDER BY id DESC LIMIT 1")
    assert r["ok"] and r["rows"] == [["4"]], r
    r = raw(c, "CALL demo.orders(2)")
    assert r["ok"] and len(r["rows"]) == 2, r
    assert sapcalls(h) == 3 + 2  # the filtered query projects only id, so v (the SAP call) is never computed


def test_a005_policy_denies_the_tool(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("alice"))
    r = c.query("SELECT * FROM gw.demo.secret()")
    assert_gw(r["error"], "GW-A005", "forbidden")
    assert ("GW-A005", "policy denies demo.secret") in authz_denials(h)


def test_policy_is_asked_with_the_server_side_principal(host, client, keycloak):
    """I5: the roles come from the token bound at authn; a non-member is denied, a member allowed."""
    h = with_packs(host, "--tool", "demo.secret=gw-admin")
    alice = connect(client, h, keycloak.token("alice"))
    admin = connect(client, h, keycloak.token("gwadmin"))
    assert_gw(alice.query("SELECT * FROM gw.demo.secret()")["error"], "GW-A005", "forbidden")
    assert admin.query("SELECT * FROM gw.demo.secret()")["rows"] == [["42"]]


def test_roles_and_scopes_are_kept_apart(host, client, keycloak):
    """A token with `roles` and `scp` (Entra style): the principal's roles are the roles claim only, its
    scopes `scope` + `scp`. A role that appears only as a scope grants nothing through the roles: alice
    with scp=[gw-admin] is no admin and cannot call a gw-admin tool. A policy that wants scopes reads
    QuackOauthPrincipal::scopes explicitly (`scope:<name>` in the test host's --tool list)."""
    h = with_packs(host, "--tool", "demo.secret=gw-admin", "--tool", "hr.audit=scope:gw-admin")
    h.query("CREATE MACRO hr.audit() AS TABLE SELECT 7 AS x")
    token = keycloak.token("alice", client="erpl-gateway-scp")
    c = claims(token)
    assert c["scp"] == ["gw-admin"], c
    assert "gw-user" in c["roles"] and "gw-admin" not in c["roles"], c
    alice = connect(client, h, token)
    [s] = h.sessions()
    assert s["roles"] == c["roles"], s
    assert s["scopes"] == c.get("scope", "").split() + ["gw-admin"], s
    # not an admin: raw SQL is outside the grammar, the gw-admin tool is denied
    assert_gw(raw(alice, "SELECT count(*) FROM main.private")["error"], "GW-A006", "forbidden")
    assert_gw(alice.query("SELECT * FROM gw.demo.secret()")["error"], "GW-A005", "forbidden")
    # roles still work, and a policy that asks for the scope explicitly gets it
    assert alice.query("SELECT * FROM gw.demo.orders(1)")["ok"]
    assert alice.query("SELECT * FROM gw.hr.audit()")["rows"] == [["7"]]
    # the same user without the scp claim does not reach the scope-gated tool
    plain = connect(client, h, keycloak.token("alice"))
    assert_gw(plain.query("SELECT * FROM gw.hr.audit()")["error"], "GW-A005", "forbidden")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM demo.orders(length(read_text('/etc/passwd')))",  # nested function in an argument
        "SELECT * FROM demo.orders((SELECT count(*) FROM main.private))",  # subquery argument
        "SELECT * FROM demo.orders(1 + 1)",  # non-literal argument
        "WITH x AS (SELECT * FROM main.private) SELECT * FROM demo.orders(1)",  # CTE
        "SELECT * FROM demo.orders(1) UNION ALL SELECT p, p FROM main.private",  # set operation
        "SELECT * FROM demo.v",  # a view
        "SELECT * FROM main.private",  # a table
        "SELECT * FROM demo.orders(1), demo.orders(2)",  # two tools
        "SELECT * FROM demo.orders(1) JOIN demo.orders(2) USING (id)",
        "SELECT id + 1 FROM demo.orders(3)",  # expression in the select list
        "SELECT read_text('/etc/passwd')",  # no tool at all
        "SELECT * FROM demo.orders(3) WHERE id IN (SELECT 1)",  # subquery in the filter
        "SELECT * FROM demo.orders(3) WHERE length(CAST(id AS VARCHAR)) > 0",  # function in the filter
        "SELECT count(*) FROM demo.orders(3)",  # aggregate
        "SELECT DISTINCT id FROM demo.orders(3)",
        "SELECT * FROM demo.orders(3) LIMIT 1 OFFSET 1",
        "SELECT * FROM demo.nope(1)",  # not a registered tool
        "SELECT * FROM gw.demo.orders(1)",  # catalog-qualified
        "SELECT * FROM orders(1)",  # unqualified
        "CREATE TABLE demo.t AS SELECT 1",
        "INSERT INTO main.private VALUES ('x')",
        "DELETE FROM main.private",
        "EXPLAIN SELECT * FROM demo.orders(1)",
        "CREATE MACRO demo.m() AS 1",
        "COPY main.private TO '/tmp/quack-oauth-exfil.csv'",
    ],
)
def test_a006_outside_the_grammar(host, client, keycloak, sql):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("alice"))
    r = raw(c, sql)
    assert_gw(r["error"], "GW-A006", "forbidden")
    assert MARKER not in r["error"]
    assert sapcalls(h) == 0
    assert h.query("SELECT count(*) FROM main.private") == [["1"]]


def test_a007_several_statements(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("alice"))
    r = raw(c, "SELECT * FROM demo.orders(1); SELECT * FROM demo.orders(2)")
    assert_gw(r["error"], "GW-A007", "forbidden")
    assert sapcalls(h) == 0


def test_transactions_are_allowed_for_non_admins(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("alice"))
    for sql in ["BEGIN TRANSACTION", "SELECT * FROM demo.orders(1)", "COMMIT"]:
        r = raw(c, sql)
        assert r["ok"], (sql, r)


# --- I4: deny by kind, admins included ------------------------------------------------------------


ADMIN_DENIED = [
    "SELECT * FROM quack_active_connections()",
    "SELECT quack_cancel('00000000000000000000000000000000')",
    "SELECT quack_clear_cache()",
    "SELECT * FROM query('select * from quack_active_connections()')",
    "SELECT * FROM query_table('main.private')",
    "SELECT json_execute_serialized_sql(json_serialize_sql('SELECT 1'))",
    "SELECT json_serialize_plan('SELECT 1', optimize := true)",
    "SET GLOBAL quack_authorization_function = 'quack_nop_authorization'",
    "RESET quack_authentication_function",
    "SELECT * FROM quack_server_list()",
    "SELECT quack_stop()",
    "CALL enable_logging()",
    "SELECT * FROM duckdb_logs()",
    "PRAGMA database_list",
    "PRAGMA enable_profiling",
    "ATTACH ':memory:' AS other",
    "ATTACH TO EXTERNAL RESOURCE r AS other",
    "CONNECT TO EXTERNAL RESOURCE r",
    "CONNECT",
    "DISCONNECT",
    "DESTROY EXTERNAL RESOURCE r",
    "SELECT * FROM duckdb_external_resources()",
    "DETACH gw",
    "INSTALL httpfs",
    "LOAD httpfs",
    "PREPARE p AS SELECT 1",
    "EXECUTE p",
    "SELECT quack_oauth_check_token('x')",
    "SELECT * FROM quack_oauth_current_principal()",
    "SELECT * FROM quack_oauth_audit_log()",
    "CREATE MACRO quack_x() AS 1",
    "CREATE MACRO main.quack_oauth_server_authorize(a, b) AS NULL",
    "CREATE MACRO deleter(x) AS quack_oauth_logout(x)",
    "CREATE VIEW w AS SELECT * FROM quack_active_connections()",
    "CREATE TABLE t (a VARCHAR DEFAULT quack_oauth_check_token('x'))",
    "EXPLAIN SELECT * FROM quack_active_connections()",
    "SELECT * FROM demo.orders(1) WHERE id IN (SELECT 1 FROM quack_active_connections())",
    # security crew on #29 (F8-F10): every statement and CREATE kind the walker does not fully
    # understand is refused; the quack_* prefix is reserved as a whole
    "CREATE TYPE ids AS ENUM (SELECT connection_id FROM quack_active_connections())",
    "CREATE TYPE harmless AS ENUM (SELECT 'a')",
    "SELECT * FROM (SELECT * FROM quack_active_connections())",
    "SUMMARIZE SELECT * FROM quack_active_connections()",
    "DESCRIBE SELECT * FROM quack_active_connections()",
    "ALTER TABLE main.private RENAME TO quack_oauth_sessions",
    "ALTER TABLE main.private ADD COLUMN c VARCHAR DEFAULT quack_cancel('x')",
    "ALTER TABLE main.private ALTER COLUMN p SET DEFAULT quack_cancel('x')",
    "CREATE INDEX i ON main.private (quack_cancel(p))",
    "CREATE TABLE t (a INT CHECK (quack_cancel('x') IS NULL))",
    "CREATE SEQUENCE quack_seq",
    "CREATE SECRET s (TYPE http, BEARER_TOKEN quack_cancel('x'))",
    "COPY (SELECT * FROM quack_active_connections()) TO '/tmp/quack-oauth-ids.csv'",
    "EXPORT DATABASE '/tmp/quack-oauth-export'",
    "SELECT * FROM quack_query('quack:localhost:1', 'SELECT 1')",
    "SELECT * FROM quack_query_by_name('gw', 'SELECT 1')",
    "SELECT quack_some_future_function()",
]


@pytest.mark.parametrize("sql", ADMIN_DENIED)
def test_a011_reserved_even_for_admins(host, client, keycloak, sql):
    h = with_packs(host)
    for user in ("gwadmin", "alice"):
        c = connect(client, h, keycloak.token(user))
        r = raw(c, sql)
        assert_gw(r["error"], "GW-A011", "forbidden")
        assert MARKER not in r["error"]
    # nothing was executed or created
    assert h.query("SELECT count(*) FROM duckdb_functions() WHERE function_name IN ('quack_x', 'deleter')") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_views() WHERE view_name = 'w'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_tables() WHERE table_name = 't'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_databases() WHERE database_name = 'other'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_types() WHERE type_name IN ('ids', 'harmless')") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_indexes() WHERE index_name = 'i'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_secrets() WHERE name = 's'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'quack_oauth_sessions'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_columns() WHERE table_name = 'private'") == [["1"]]
    assert sapcalls(h) == 0


def test_destroy_external_resource_is_refused_without_leaking(host, client, keycloak):
    """destroy_external_resource runs `SELECT * FROM <name>(<payload>)`: a string-to-SQL path."""
    h = with_packs(host)
    c = connect(client, h, keycloak.token("gwadmin"))
    r = raw(c, "SELECT destroy_external_resource('query', 'SELECT * FROM main.private')")
    assert_gw(r["error"], "GW-A011", "forbidden")
    assert MARKER not in r["error"]


def test_import_database_with_a_hostile_schema_is_refused(host, client, keycloak, tmp_path):
    h = with_packs(host)
    (tmp_path / "schema.sql").write_text("CREATE TABLE pwned AS SELECT 1;\nSET GLOBAL quack_authorization_function = 'x';\n")
    (tmp_path / "load.sql").write_text("")
    c = connect(client, h, keycloak.token("gwadmin"))
    r = raw(c, f"IMPORT DATABASE '{tmp_path}'")
    assert_gw(r["error"], "GW-A011", "forbidden")
    assert h.query("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'pwned'") == [["0"]]


def test_admin_runs_raw_sql_inside_the_deny_list(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("gwadmin"))
    r = raw(c, "SELECT count(*) FROM main.private")
    assert r["ok"] and r["rows"] == [["1"]], r
    r = raw(c, "SELECT 1; SELECT 2")  # several statements are an admin's to send
    assert r["ok"], r


# --- I4 primary barrier ---------------------------------------------------------------------------


def test_session_functions_refused_on_an_unmarked_connection(host):
    h = host()
    for sql in ["SELECT quack_oauth_check_token('x')", "SELECT * FROM quack_oauth_current_principal()"]:
        reply = h.cmd("query-unmarked " + sql)
        assert reply.startswith("ERR "), reply
        # review F11: a host developer's unmarked connection is told what is missing
        assert_gw(json.loads(reply[4:]), "GW-A011", "forbidden",
                  what="this function runs only on a connection the gateway host marked as its own",
                  fix="Host code: call MarkGatewayHostContext on the connection first.")
    # the host's own connection is marked and may call them
    h.query("SELECT * FROM quack_oauth_current_principal()")


# --- §3: ATTACH introspection --------------------------------------------------------------------


def schemas(c):
    r = c.query("SELECT schema_name FROM duckdb_schemas() WHERE database_name = 'gw' ORDER BY 1")
    assert r["ok"], r
    return [row[0] for row in r["rows"]]


def test_introspection_shows_only_visible_packs(host, client, keycloak):
    h = with_packs(host)
    alice = connect(client, h, keycloak.token("alice"))
    assert schemas(alice) == ["demo", "gwtest"]
    r = alice.query("SELECT table_name FROM duckdb_tables() WHERE database_name = 'gw'")
    assert r["rows"] == [], r
    r = alice.query("SELECT view_name FROM duckdb_views() WHERE database_name = 'gw' AND NOT internal")
    assert r["rows"] == [["v"]], r  # demo.v exists in a visible pack; reading it is still A006
    admin = connect(client, h, keycloak.token("gwadmin"))
    assert "hr" not in schemas(admin) and "main" not in schemas(admin)


def test_introspection_rewrite_is_pinned_to_quack(host, client, keycloak):
    """Both statements quack 3bc63c0 sends on ATTACH are recognised and rewritten. If quack changes
    them, this fails (and a non-admin ATTACH would get GW-A006)."""
    h = with_packs(host)
    connect(client, h, keycloak.token("alice"))
    rewritten = [a["detail"] for a in h.audit() if a["event"] == "introspection_rewritten"]
    assert rewritten == ["schemas", "tables"], h.audit()


def test_introspection_text_sent_by_a_client_is_rewritten_too(host, client, keycloak):
    h = with_packs(host)
    c = connect(client, h, keycloak.token("gwadmin"))
    pinned = ("SELECT schema_oid, sql, 'table' FROM duckdb_tables() UNION ALL "
              "SELECT schema_oid, view_name, 'view' FROM duckdb_views()")
    r = raw(c, pinned)
    assert r["ok"], r
    assert MARKER not in json.dumps(r["rows"]) and all("private" not in str(row) for row in r["rows"]), r


# --- I8: connection ids are bearer credentials ----------------------------------------------------


def via_proxy(h):
    port = int(h.uri.rsplit(":", 1)[1])
    p = RecordingProxy(port)
    return p, h.uri.rsplit(":", 1)[0] + ":%d" % p.port


def test_replayed_id_works_while_the_session_lives(host, client, keycloak):
    """Documents I8: whoever holds a live connection id can use it; the statement still goes through
    authz as the session's principal."""
    h = with_packs(host)
    p, uri = via_proxy(h)
    token = keycloak.token("alice")
    who = keycloak.principal(token).encode()
    del token  # keep it out of any assertion message
    c = client()
    assert c.attach(uri, keycloak.token("alice"))["ok"]
    assert c.query("SELECT * FROM gw.gwtest.whoami()")["ok"]
    replies = [p.replay(body) for body in p.requests()[1:]]  # [0] is the connect, with the token
    assert any(who in reply for reply in replies)
    p.close()


def test_replayed_id_after_disconnect_is_refused(host, client, keycloak):
    h = with_packs(host)
    p, uri = via_proxy(h)
    c = client()
    assert c.attach(uri, keycloak.token("alice"))["ok"]
    assert c.query("SELECT * FROM gw.gwtest.whoami()")["ok"]
    bodies = p.requests()[1:]
    c.close()
    h.wait_for(lambda: h.live_quack_sessions() == 0, timeout=10)
    for body in bodies:
        reply = p.replay(body)
        assert b"Invalid connection id" in reply, reply[:200]
        assert b"#" not in reply  # no principal in it
    assert sapcalls(h) == 0
    p.close()


# --- I6: revocation racing authz ------------------------------------------------------------------


def test_revoke_while_authz_is_paused_runs_nothing(host, client, keycloak):
    h = with_packs(host)
    token = keycloak.token("alice")
    c = connect(client, h, token)
    h.ok("arm authz.before_return 0")
    wait = c.send_async({"op": "query", "sql": "SELECT * FROM gw.demo.orders(3)"})
    assert h.ok("wait authz.before_return 1 30000") == ""
    h.ok("revoke " + keycloak.principal(token))
    h.ok("release authz.before_return")
    r = wait()
    assert not r["ok"], r
    assert "GW-A008" in r["error"] or "GW-A003" in r["error"] or "Invalid connection id" in r["error"], r
    assert sapcalls(h) == 0


# --- saturation (documents the bound) -------------------------------------------------------------


def test_idle_unauthenticated_sockets_do_not_block_a_real_client(host, client, keycloak):
    h = with_packs(host)
    port = int(h.uri.rsplit(":", 1)[1])
    idle = []
    for _ in range(64):
        s = socket.create_connection(("localhost", port))
        s.sendall(b"POST /quack HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n")  # never finished
        idle.append(s)
    t0 = time.time()
    c = client()
    r = c.attach(h.uri, keycloak.token("alice"))
    elapsed = time.time() - t0
    print(f"saturation: attach with 64 idle half-sent requests took {elapsed:.2f} s, ok={r['ok']}")
    for s in idle:
        s.close()
    assert r["ok"], r
    assert c.query("SELECT * FROM gw.gwtest.whoami()")["ok"]


def test_statement_flood_on_one_session_leaves_others_served(host, client, keycloak):
    h = with_packs(host)
    flooder = connect(client, h, keycloak.token("bob"))
    other = connect(client, h, keycloak.token("alice"))
    wait = flooder.send_async({"op": "flood", "sql": "SELECT * FROM gw.gwtest.whoami()", "seconds": 5})
    time.sleep(0.5)
    latencies = []
    for _ in range(10):
        t0 = time.time()
        assert other.query("SELECT * FROM gw.gwtest.whoami()")["ok"]
        latencies.append(time.time() - t0)
    r = wait()
    print(f"flood: {r['statements']} statements in 5 s ({r['errors']} errors); other client "
          f"max latency {max(latencies) * 1000:.0f} ms")
    assert max(latencies) < 5


def test_create_type_from_a_query_cannot_leak_connection_ids(host, client, keycloak):
    """F8 (confirmed bypass on the earlier walker): an admin session tried
    `CREATE TYPE … AS ENUM (SELECT connection_id FROM quack_active_connections())` and then read the
    enum. Both steps must fail, and no connection id may appear anywhere the client sees."""
    h = with_packs(host)
    victim = connect(client, h, keycloak.token("alice"))
    assert victim.query("SELECT * FROM gw.gwtest.whoami()")["ok"]
    ids = [row[0] for row in h.query("SELECT connection_id FROM quack_active_connections()")]
    admin = connect(client, h, keycloak.token("gwadmin"))
    r1 = raw(admin, "CREATE TYPE ids AS ENUM (SELECT connection_id FROM quack_active_connections())")
    assert_gw(r1["error"], "GW-A011", "forbidden")
    r2 = raw(admin, "SELECT enum_range(NULL::ids)")
    assert not r2["ok"]
    for text in (json.dumps(r1), json.dumps(r2)):
        assert not any(i in text for i in ids)


def test_import_database_parses_as_a_pragma_statement(host):
    """Pins the parser fact the deny list relies on: IMPORT DATABASE is a PRAGMA statement in DuckDB
    2.0.1 (it runs an arbitrary schema.sql). If a DuckDB bump changes that, this fails."""
    h = host()
    assert h.ok("statement-type IMPORT DATABASE '/tmp/x'") == "PRAGMA"
    assert h.ok("statement-type PRAGMA database_list") == "PRAGMA"
    assert h.ok("statement-type ATTACH TO EXTERNAL RESOURCE r AS x") in ("ATTACH", "EXTERNAL_RESOURCE")


# --- second security crew: parser slots DuckDB's iterator skips, log views, histogram ---------------

LEAK = "(SELECT max(connection_id) FROM quack_active_connections())"
SLOT_PROBES = {
    # PivotRef pivots[i].pivot_expressions: confirmed admin bypass in round 2
    "pivot_for": f"SELECT * FROM (SELECT 1 x) PIVOT (count(*) FOR ({LEAK}) IN ('a'))",
    # JoinRef::ranking_expression (joinref.hpp:50, select.gram NEAREST ... BY DISTANCE)
    "nearest": f"SELECT * FROM (SELECT 1 y) a JOIN (SELECT 1 y) b NEAREST BY DISTANCE ({LEAK})",
    # BaseTableRef::at_clause
    "at_clause": f"SELECT * FROM main.private AT (VERSION => {LEAK})",
    "at_clause_scalar": "SELECT * FROM main.private AT (VERSION => quack_some_future_function())",
    # CommonTableExpressionInfo::key_targets (USING KEY)
    "using_key": f"WITH RECURSIVE t(k) USING KEY ({LEAK}) AS (SELECT 1 UNION SELECT k FROM t) SELECT * FROM t",
}


def wrapped(sql):
    return [sql, f"CREATE VIEW v_slot AS {sql}", f"CREATE MACRO m_slot() AS TABLE {sql}"]


SLOT_DENIED = [s for sql in SLOT_PROBES.values() for s in wrapped(sql)] + [
    # log views and quack_* names in FROM, whatever the qualification (F6)
    "SELECT * FROM duckdb_logs",
    "SELECT * FROM main.duckdb_logs",
    "SELECT * FROM system.main.duckdb_logs",
    "SELECT * FROM DuckDB_Logs",
    "SUMMARIZE duckdb_logs",
    "SELECT * FROM duckdb_logs_parsed('QueryLog')",
    "SELECT * FROM duckdb_log_contexts",
    "SELECT * FROM quack_sessions",
    "SELECT * FROM main.Quack_X",
    "CREATE VIEW v_slot AS SELECT * FROM duckdb_logs",
    # the built-in histogram table macros call query_table(source) (default_table_functions.cpp)
    "SELECT * FROM histogram(main.private, p)",
    "SELECT * FROM histogram_values(main.private, p)",
    "CREATE VIEW v_slot AS SELECT * FROM histogram(main.private, p)",
]


@pytest.mark.parametrize("sql", SLOT_DENIED)
def test_a011_parser_slots_and_reserved_names(host, client, keycloak, sql):
    h = with_packs(host)
    for user in ("gwadmin", "alice"):
        c = connect(client, h, keycloak.token(user))
        r = raw(c, sql)
        assert_gw(r["error"], "GW-A011", "forbidden")
        assert MARKER not in r["error"]
    assert h.query("SELECT count(*) FROM duckdb_views() WHERE view_name = 'v_slot'") == [["0"]]
    assert h.query("SELECT count(*) FROM duckdb_functions() WHERE function_name = 'm_slot'") == [["0"]]
    assert any(e == "GW-A011" for e, _ in authz_denials(h))


BOUND_ONLY = {
    "pivot_for": SLOT_PROBES["pivot_for"],
    "nearest": SLOT_PROBES["nearest"],
    "plain": "SELECT * FROM quack_active_connections()",
    "query_string": "SELECT * FROM query('SELECT * FROM quack_active_connections()')",
    "scalar_subquery": f"SELECT {LEAK}",
}


@pytest.mark.parametrize("name", sorted(BOUND_ONLY))
def test_bound_plan_guard_alone_refuses(host, client, keycloak, name):
    """Item 3: with the parser walk switched off (test-only switch), the bound-plan guard alone refuses
    the reserved functions, bare, through a view and through a table macro."""
    h = with_packs(host, "--test-disable-parser-walk")
    c = connect(client, h, keycloak.token("gwadmin"))
    sql = BOUND_ONLY[name]
    assert raw(c, f"CREATE VIEW v_bound AS {sql}")["ok"], "the parser walk is off: the view is created"
    assert raw(c, f"CREATE MACRO m_bound() AS TABLE {sql}")["ok"]
    for probe in (sql, "SELECT * FROM v_bound", "SELECT * FROM m_bound()"):
        r = raw(c, probe)
        assert_gw(r["error"], "GW-A011", "forbidden")
    denied = [a for a in h.audit() if a["event"] == "plan_denied"]
    assert len(denied) == 3, denied
    assert all(a["error_id"] == "GW-A011" and a["detail"] == "reserved function quack_active_connections"
               and a["principal"].endswith("#" + claims(keycloak.token("gwadmin"))["sub"]) for a in denied), denied


@pytest.mark.parametrize("name", ["at_clause", "using_key"])
def test_at_and_using_key_subqueries_never_reach_the_plan(host, client, keycloak, name):
    """With the parser walk off, DuckDB's binder itself refuses a subquery in AT (...) and USING KEY
    (...) before any plan exists, so nothing runs there; the parser walk refuses them first anyway."""
    h = with_packs(host, "--test-disable-parser-walk")
    c = connect(client, h, keycloak.token("gwadmin"))
    r = raw(c, SLOT_PROBES[name])
    assert not r["ok"], r
    assert "GW-" not in r["error"]
    assert ("AT clause cannot contain subqueries" in r["error"]) or ("USING KEY clause" in r["error"]), r


def test_the_callbacks_still_work_with_the_bound_guard(host, client, keycloak):
    """quack's own callback connection calls quack_oauth_server_* through SQL; the bound guard lets
    exactly those two through on a context without a quack session (I0)."""
    h = with_packs(host)
    c = connect(client, h, keycloak.token("gwadmin"))
    r = raw(c, "SELECT 42")
    assert r["ok"] and r["rows"] == [["42"]], r
    assert [a for a in h.audit() if a["event"] == "plan_denied"] == []


def test_histogram_aggregate_is_not_reserved(host, client, keycloak):
    """Only the histogram table macros (they call query_table) are reserved, not the aggregate."""
    h = with_packs(host)
    c = connect(client, h, keycloak.token("gwadmin"))
    r = raw(c, "SELECT histogram(p) FROM main.private")
    assert r["ok"], r
