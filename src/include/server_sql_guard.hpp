#pragma once

#include <memory>
#include <string>
#include <vector>

#include "duckdb/common/vector.hpp"
#include "duckdb/common/unique_ptr.hpp"
#include "duckdb/parser/sql_statement.hpp"
#include "duckdb/planner/logical_operator.hpp"

#include "gw_errors.hpp"

namespace quack_oauth {

struct SqlGuardVerdict {
	bool allowed = true;
	GwError error = GwError::A011;
	std::string detail;      // audit only
	std::string client_what; // replaces the catalogue's <what> for the client; empty: the catalogue's
};

using ParsedStatements = duckdb::vector<duckdb::unique_ptr<duckdb::SQLStatement>>;

// Parses with DuckDB's built-in parser. False (and no statements) when the SQL does not parse.
bool ParseRequest(const std::string &sql, ParsedStatements &out);

// IDENTITY-CONTRACT I4, deny by kind, for every principal (admins included): walks the whole parse
// tree and refuses (GW-A011) any statement or function that runs SQL or calls a function named by a
// string, the quack and quack_oauth session functions, server lifecycle, logging and profiling,
// INSTALL/LOAD, ATTACH/DETACH/CONNECT, SET/RESET, PRAGMA (IMPORT DATABASE included),
// PREPARE/EXECUTE, external resources and CREATE of reserved names. A tree it cannot walk is
// refused (GW-A006).
SqlGuardVerdict CheckDenyByKind(const ParsedStatements &statements);
SqlGuardVerdict CheckDenyByKind(const std::string &sql);

// IDENTITY-CONTRACT §3, the closed grammar for non-admins, for one statement.
struct GrammarVerdict {
	enum class Kind { Reject, ToolCall, Transaction };
	Kind kind = Kind::Reject;
	std::string pack; // ToolCall: schema of the tool, as written
	std::string tool; // ToolCall: the tool's name, as written
	std::string detail;
};
GrammarVerdict CheckNonAdminGrammar(duckdb::SQLStatement &statement);

// Strict mesh peer-link SQL check: true iff `statements` is a single
// `SELECT <*|col...> FROM mesh_exec('<non-null string literal>')` with no CTE, WHERE, GROUP BY,
// HAVING, QUALIFY, SAMPLE, modifiers, set operations, subqueries, named args, or qualifiers.
bool IsStrictMeshExecSelect(const ParsedStatements &statements, std::string &detail);

// The ATTACH introspection statements of quack 3bc63c0 (pinned). Returns the index of the pinned
// statement that `statement` equals as a normalized parse tree, or -1.
int MatchIntrospection(duckdb::SQLStatement &statement);
// The pinned texts, as quack 3bc63c0 sends them.
const std::vector<std::string> &PinnedIntrospectionTexts();
// The rewrite of pinned statement `index` that shows only `packs` (schema names).
std::string RewriteIntrospection(int index, const std::vector<std::string> &packs);

// True for names a client may never create or shadow: the two callbacks and anything named quack_*
// or quack_oauth_* (case-insensitive, any schema).
bool IsReservedObjectName(const std::string &name);

// IDENTITY-CONTRACT I4, second layer (security crew round 2, item 3): the bound plan. Returns the
// first LogicalGet table function or bound scalar/aggregate/window function in `plan` that is on
// the I4 deny list or named quack_*, or "" when there is none. `allow_callbacks` lets the two
// quack_oauth_server_* callbacks through (quack's own callback connection calls them).
// `allow_mesh_exec` lets the mesh_exec table function (LOGICAL_GET only) through for admitted peer
// sessions; every other mesh_* or denied function remains refused.
std::string FindDeniedInPlan(duckdb::LogicalOperator &plan, bool allow_callbacks, bool allow_mesh_exec = false);
// What the client is told for a denied function `name` (the catalogue's <what> when empty).
std::string DeniedFunctionClientWhat(const std::string &name);

} // namespace quack_oauth
