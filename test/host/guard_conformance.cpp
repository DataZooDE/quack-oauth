// I4 parser-slot conformance (security crew round 2, item 2). Test-only, never shipped.
//
// One statement per parser slot that can hold an expression, a subquery or a table reference, each
// reaching quack_active_connections() (or, where only a name can sit, a reserved name). Every one
// must be refused by BOTH I4 layers on their own:
//   - the parser walk (CheckDenyByKind): GW-A011, for every statement;
//   - the bound-plan guard (FindDeniedInPlan, run where the gateway runs it: a planner extension's
//     post_bind, before any optimizer): finds the reserved leaf, for every statement that gets a plan. Where DuckDB's
//     binder refuses the statement itself (no subqueries in AT/USING KEY/PIVOT IN), that refusal is
//     pinned instead, so a bump that starts accepting them turns this test red.
//
// Bump checklist (DuckDB or quack): every new ParsedExpression / TableRef / QueryNode member under
// src/include/duckdb/parser/tableref/, src/include/duckdb/parser/query_node/ and
// common_table_expression_info.hpp, every new TableReferenceType, QueryNodeType, ResultModifierType
// and ExpressionClass, and every new default view or table macro (default_views.cpp,
// default_table_functions.cpp) needs a case here and a walk in server_sql_guard.cpp.

#define CATCH_CONFIG_MAIN
#include "catch.hpp"

#include <string>
#include <vector>

#include "duckdb.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "quack_release.hpp"
#include "server_sql_guard.hpp"

using namespace duckdb;

namespace {

const std::string Q = "(SELECT max(connection_id) FROM quack_active_connections())";
const std::string N = "(SELECT count(*) FROM quack_active_connections())";
const std::string F = "quack_some_future_function()";
// a quack scalar that exists, for slots where DuckDB's binder refuses subqueries
const std::string S = "quack_nop_authorization('a', 'b')";

enum class Bound {
	Deny,           // planned: the bound guard must find the reserved leaf
	BinderRefuses,  // DuckDB's binder refuses the statement before any plan exists
	NotPlanned,     // DDL whose body is planned only when used (CREATE VIEW/MACRO/...), or a name-only slot
	NoLeaf          // planned, no reserved leaf on purpose (histogram: query_table is bind_replace'd away)
};

struct Case {
	const char *slot;
	std::string sql;
	Bound bound;
};

std::vector<Case> Cases() {
	return {
	    // SelectNode
	    {"select_list", "SELECT " + Q, Bound::Deny},
	    {"where", "SELECT 1 WHERE " + Q + " IS NOT NULL", Bound::Deny},
	    {"group_by", "SELECT count(*) FROM range(2) GROUP BY " + Q, Bound::Deny},
	    {"having", "SELECT count(*) FROM range(2) HAVING " + Q + " IS NOT NULL", Bound::Deny},
	    {"qualify", "SELECT range FROM range(2) QUALIFY row_number() OVER () = 1 AND " + Q + " IS NOT NULL",
	     Bound::Deny},
	    {"order_by", "SELECT 1 ORDER BY " + Q, Bound::Deny},
	    {"limit", "SELECT 1 LIMIT " + N, Bound::Deny},
	    {"offset", "SELECT 1 OFFSET " + N, Bound::Deny},
	    {"distinct_on", "SELECT DISTINCT ON (" + Q + ") 1", Bound::Deny},
	    // expressions
	    {"window_partition", "SELECT count(*) OVER (PARTITION BY " + Q + ")", Bound::Deny},
	    {"window_order", "SELECT count(*) OVER (ORDER BY " + Q + ")", Bound::Deny},
	    {"window_filter", "SELECT count(*) FILTER (WHERE " + Q + " IS NOT NULL) OVER ()", Bound::Deny},
	    {"aggregate_filter", "SELECT count(*) FILTER (WHERE " + Q + " IS NOT NULL)", Bound::Deny},
	    {"aggregate_order", "SELECT string_agg('a', ',' ORDER BY " + Q + ")", Bound::Deny},
	    {"case", "SELECT CASE WHEN " + Q + " IS NULL THEN 1 ELSE 2 END", Bound::Deny},
	    {"between", "SELECT 1 BETWEEN 0 AND length(" + Q + ")", Bound::Deny},
	    {"cast", "SELECT CAST(" + Q + " AS VARCHAR)", Bound::Deny},
	    {"collate", "SELECT " + Q + " COLLATE nocase", Bound::Deny},
	    {"lambda", "SELECT list_transform([1], lambda x: " + Q + ")", Bound::BinderRefuses},
	    {"lambda_scalar", "SELECT list_transform([1], lambda x: " + S + ")", Bound::Deny},
	    {"star_replace", "SELECT * REPLACE (" + Q + " AS x) FROM (SELECT 1 x)", Bound::Deny},
	    {"in_subquery", "SELECT 1 IN (SELECT 1 FROM quack_active_connections())", Bound::Deny},
	    {"exists", "SELECT EXISTS (SELECT 1 FROM quack_active_connections())", Bound::Deny},
	    {"any", "SELECT 'a' = ANY (SELECT connection_id FROM quack_active_connections())", Bound::Deny},
	    // TableRefs
	    {"from_function", "SELECT * FROM quack_active_connections()", Bound::Deny},
	    {"from_subquery", "SELECT * FROM (SELECT * FROM quack_active_connections())", Bound::Deny},
	    {"join_condition", "SELECT * FROM range(1) a JOIN range(1) b ON " + Q + " IS NOT NULL", Bound::Deny},
	    {"join_lateral", "SELECT * FROM range(1) a, LATERAL (SELECT * FROM quack_active_connections())",
	     Bound::Deny},
	    {"join_nearest_ranking", "SELECT * FROM (SELECT 1 y) a JOIN (SELECT 1 y) b NEAREST BY DISTANCE (" + Q + ")",
	     Bound::Deny},
	    {"pivot_for", "SELECT * FROM (SELECT 1 x) PIVOT (count(*) FOR (" + Q + ") IN ('a'))", Bound::Deny},
	    {"pivot_aggregate", "SELECT * FROM (SELECT 1 x) PIVOT (max(" + Q + ") FOR x IN (1))", Bound::BinderRefuses},
	    {"pivot_aggregate_scalar", "SELECT * FROM (SELECT 1 x) PIVOT (max(" + S + ") FOR x IN (1))", Bound::Deny},
	    {"pivot_source", "SELECT * FROM (SELECT * FROM quack_active_connections()) PIVOT (count(*) FOR state IN ('a'))",
	     Bound::Deny},
	    {"pivot_in_entry", "SELECT * FROM (SELECT 'a' x) PIVOT (count(*) FOR x IN ('a', " + Q + "))",
	     Bound::BinderRefuses},
	    {"base_table_at", "SELECT * FROM t AT (VERSION => " + Q + ")", Bound::BinderRefuses},
	    {"base_table_at_scalar", "SELECT * FROM t AT (VERSION => " + S + ")", Bound::BinderRefuses},
	    {"values", "SELECT * FROM (VALUES (" + Q + "))", Bound::Deny},
	    {"table_function_subquery", "SELECT * FROM summary((SELECT connection_id FROM quack_active_connections()))",
	     Bound::Deny},
	    {"show_summarize", "SUMMARIZE SELECT * FROM quack_active_connections()", Bound::Deny},
	    {"show_describe", "DESCRIBE SELECT * FROM quack_active_connections()", Bound::NotPlanned},
	    // CTEs
	    {"cte", "WITH c AS (SELECT * FROM quack_active_connections()) SELECT * FROM c", Bound::Deny},
	    {"cte_materialized", "WITH c AS MATERIALIZED (SELECT * FROM quack_active_connections()) SELECT * FROM c",
	     Bound::Deny},
	    {"recursive_left",
	     "WITH RECURSIVE r(x) AS (SELECT count(*) FROM quack_active_connections() UNION SELECT x FROM r WHERE false) "
	     "SELECT * FROM r",
	     Bound::Deny},
	    {"recursive_right", "WITH RECURSIVE r(x) AS (SELECT 1 UNION SELECT x + 1 FROM r WHERE x < " + N + ") SELECT * FROM r",
	     Bound::Deny},
	    {"cte_using_key",
	     "WITH RECURSIVE r(k) USING KEY (" + Q + ") AS (SELECT 1 UNION SELECT k FROM r) SELECT * FROM r",
	     Bound::BinderRefuses},
	    {"set_operation", "SELECT 1 UNION SELECT count(*) FROM quack_active_connections()", Bound::Deny},
	    // DML
	    {"insert_select", "INSERT INTO t SELECT connection_id FROM quack_active_connections()", Bound::Deny},
	    {"insert_values", "INSERT INTO t VALUES (" + Q + ")", Bound::Deny},
	    {"insert_returning", "INSERT INTO t VALUES ('a') RETURNING " + Q, Bound::BinderRefuses},
	    {"insert_returning_scalar", "INSERT INTO t VALUES ('a') RETURNING " + S, Bound::Deny},
	    {"insert_on_conflict_set", "INSERT INTO tk VALUES ('a', 'b') ON CONFLICT (k) DO UPDATE SET v = " + Q, Bound::BinderRefuses},
	    {"insert_on_conflict_set_scalar", "INSERT INTO tk VALUES ('a', 'b') ON CONFLICT (k) DO UPDATE SET v = " + S, Bound::Deny},
	    {"insert_on_conflict_where",
	     "INSERT INTO tk VALUES ('a', 'b') ON CONFLICT (k) DO UPDATE SET v = 'x' WHERE " + Q + " IS NOT NULL",
	     Bound::BinderRefuses},
	    {"insert_on_conflict_where_scalar",
	     "INSERT INTO tk VALUES ('a', 'b') ON CONFLICT (k) DO UPDATE SET v = 'x' WHERE " + S + " IS NOT NULL",
	     Bound::Deny},
	    {"update_set", "UPDATE t SET p = " + Q, Bound::Deny},
	    {"update_where", "UPDATE t SET p = 'x' WHERE " + Q + " IS NOT NULL", Bound::Deny},
	    {"update_from", "UPDATE t SET p = c.connection_id FROM quack_active_connections() c", Bound::Deny},
	    {"update_returning", "UPDATE t SET p = 'x' RETURNING " + Q, Bound::BinderRefuses},
	    {"update_returning_scalar", "UPDATE t SET p = 'x' RETURNING " + S, Bound::Deny},
	    {"delete_where", "DELETE FROM t WHERE p = " + Q, Bound::Deny},
	    {"delete_using", "DELETE FROM t USING quack_active_connections() c WHERE t.p = c.connection_id", Bound::Deny},
	    {"delete_returning", "DELETE FROM t RETURNING " + Q, Bound::BinderRefuses},
	    {"delete_returning_scalar", "DELETE FROM t RETURNING " + S, Bound::Deny},
	    {"merge_source",
	     "MERGE INTO t USING (SELECT connection_id AS p FROM quack_active_connections()) s ON t.p = s.p "
	     "WHEN NOT MATCHED THEN INSERT VALUES (s.p)",
	     Bound::Deny},
	    {"merge_join_condition", "MERGE INTO t USING (SELECT 'a' AS p) s ON t.p = " + Q + " WHEN MATCHED THEN DELETE",
	     Bound::Deny},
	    {"merge_action_condition",
	     "MERGE INTO t USING (SELECT 'a' AS p) s ON t.p = s.p WHEN MATCHED AND " + Q + " IS NOT NULL THEN DELETE",
	     Bound::Deny},
	    {"merge_update_set", "MERGE INTO t USING (SELECT 'a' AS p) s ON t.p = s.p WHEN MATCHED THEN UPDATE SET p = " + Q,
	     Bound::Deny},
	    {"merge_insert_values",
	     "MERGE INTO t USING (SELECT 'a' AS p) s ON t.p = s.p WHEN NOT MATCHED THEN INSERT VALUES (" + Q + ")",
	     Bound::Deny},
	    {"copy_select", "COPY (SELECT * FROM quack_active_connections()) TO '/dev/null' (FORMAT csv)", Bound::Deny},
	    {"explain", "EXPLAIN SELECT * FROM quack_active_connections()", Bound::Deny},
	    {"call", "CALL quack_active_connections()", Bound::Deny},
	    {"create_table_as", "CREATE TABLE t4 AS SELECT * FROM quack_active_connections()", Bound::Deny},
	    // DDL: the body is planned when it is used
	    {"create_view", "CREATE VIEW v AS SELECT * FROM quack_active_connections()", Bound::NotPlanned},
	    {"create_table_macro", "CREATE MACRO m() AS TABLE SELECT * FROM quack_active_connections()", Bound::NotPlanned},
	    {"create_scalar_macro", "CREATE MACRO m() AS " + Q, Bound::NotPlanned},
	    {"macro_default_parameter", "CREATE MACRO m(a := " + F + ") AS a", Bound::NotPlanned},
	    {"column_default", "CREATE TABLE t3 (a VARCHAR DEFAULT " + F + ")", Bound::NotPlanned},
	    {"generated_column", "CREATE TABLE t3 (a INT, b INT AS (" + F + "))", Bound::NotPlanned},
	    {"check_constraint", "CREATE TABLE t3 (a INT CHECK (" + F + " IS NULL))", Bound::NotPlanned},
	    {"index_expression", "CREATE INDEX i ON t (" + F + ")", Bound::NotPlanned},
	    {"alter_add_column_default", "ALTER TABLE t ADD COLUMN c VARCHAR DEFAULT " + F, Bound::NotPlanned},
	    {"alter_set_default", "ALTER TABLE t ALTER COLUMN p SET DEFAULT " + F, Bound::NotPlanned},
	    {"alter_type_using", "ALTER TABLE t ALTER p TYPE VARCHAR USING " + F, Bound::NotPlanned},
	    {"create_type_enum_query", "CREATE TYPE e AS ENUM (SELECT connection_id FROM quack_active_connections())",
	     Bound::Deny},
	    {"create_secret_option", "CREATE SECRET s (TYPE http, BEARER_TOKEN " + F + ")", Bound::NotPlanned},
	    // names in FROM (F6)
	    {"log_view", "SELECT * FROM duckdb_logs", Bound::Deny},
	    {"log_view_qualified", "SELECT * FROM system.main.duckdb_logs", Bound::Deny},
	    {"log_view_summarize", "SUMMARIZE duckdb_logs", Bound::Deny},
	    {"logs_parsed_macro", "SELECT * FROM duckdb_logs_parsed('QueryLog')", Bound::Deny},
	    {"quack_table_name", "SELECT * FROM main.quack_x", Bound::NotPlanned},
	    {"histogram", "SELECT * FROM histogram(t, p)", Bound::NoLeaf},
	    {"histogram_values", "SELECT * FROM histogram_values(t, p)", Bound::NoLeaf},
	};
}

// What the pre-optimizer guard saw for the last plan, captured where the gateway's guard runs.
std::string g_found;
bool g_planned = false;

void Capture(PlannerExtensionInput &, BoundStatement &statement) {
	g_planned = true;
	g_found = statement.plan ? quack_oauth::FindDeniedInPlan(*statement.plan, false) : std::string();
}

} // namespace

TEST_CASE("every parser slot is refused by the parser walk (I4, layer 1)", "[conformance]") {
	for (auto &c : Cases()) {
		INFO("slot " << c.slot << ": " << c.sql);
		auto verdict = quack_oauth::CheckDenyByKind(c.sql);
		CHECK(!verdict.allowed);
		CHECK(quack_oauth::GwErrorId(verdict.error) == std::string("GW-A011"));
	}
}

TEST_CASE("every planned slot is refused by the bound-plan guard on its own (I4, layer 2)", "[conformance]") {
	DBConfig config;
	PlannerExtension capture;
	capture.post_bind_function = Capture;
	PlannerExtension::Register(config, capture);
	DuckDB db(nullptr, &config);
	Connection con(db);
	// quack's functions must exist to bind: the pinned release file, LOADed (P27), as in the gateway.
	quack_oauth_test::LoadPinnedQuack(con, quack_oauth_test::DefaultQuackPath());
	REQUIRE(!con.Query("CREATE TABLE t (p VARCHAR); CREATE TABLE tk (k VARCHAR PRIMARY KEY, v VARCHAR)")->HasError());
	for (auto &c : Cases()) {
		INFO("slot " << c.slot << ": " << c.sql);
		g_found.clear();
		g_planned = false;
		string error;
		try {
			con.context->ExtractPlan(c.sql);
		} catch (std::exception &ex) {
			error = ErrorData(ex).RawMessage();
		}
		INFO("error: " << error);
		INFO("bound guard found: " << g_found);
		switch (c.bound) {
		case Bound::Deny:
			CHECK(error.empty());
			CHECK(g_planned);
			CHECK(!g_found.empty());
			break;
		case Bound::BinderRefuses:
			CHECK(!error.empty());
			CHECK(!g_planned);
			break;
		case Bound::NotPlanned:
			CHECK(g_found.empty());
			break;
		case Bound::NoLeaf:
			CHECK(error.empty());
			CHECK(g_found.empty());
			break;
		}
	}
}

TEST_CASE("mesh_* control and exec functions are refused by the parser walk (I4, layer 1)", "[conformance][mesh]") {
	for (const std::string &fn :
	     {"mesh_up", "mesh_down", "mesh_invite", "mesh_join", "mesh_approve", "mesh_revoke", "mesh_discover",
	      "mesh_reconcile", "mesh_rotate_key", "mesh_set_peer_uri", "mesh_exec"}) {
		INFO("mesh function: " << fn);
		auto verdict = quack_oauth::CheckDenyByKind("SELECT * FROM " + fn + "('x')");
		CHECK(!verdict.allowed);
		CHECK(quack_oauth::GwErrorId(verdict.error) == std::string("GW-A011"));
	}
}
