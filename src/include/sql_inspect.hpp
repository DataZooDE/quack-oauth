#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "authz.hpp"

namespace duckdb {
class ClientContext;
}

namespace quack_oauth {

// Result of parsing the incoming SQL into the bits the authz layer needs.
//
// `action` is the coarse verb the policy gates on -- backward-compatible
// with the old DetectAction model: SELECT and friends still map to
// `Action::Scan`. INSERT / UPDATE / DELETE / DDL / non-quack PRAGMA now
// surface as their own actions (carving the old "everything falls back
// to Scan" model).
//
// `objects` is the set of schema-objects the statement touches: tables,
// views, and table-function-references that resolve to a base table.
// Entries are lowercased and deduped, and come in two shapes:
//
//   * `"schema.table"` for base tables and views. Only the exact
//     information_schema.tables view is exempt. Other system views fail
//     closed, including settings, variables, prepared SQL and logs.
//   * `"fn:<name>"` for table-function references (`fn:read_csv`,
//     `fn:postgres_query`). These reach secrets, remote endpoints and
//     attached catalogs by path, which schema-scoped rules never gated,
//     so default-deny must cover them. The reserved `fn:` prefix cannot
//     collide with a `schema.table` name. Only duckdb_tables and
//     duckdb_columns are exempt; variables, logs and secrets are surfaced.
//
// A name with a database sets `unsafe`, also `a.b` if there is a database
// `a`: DuckDB reads it as catalog.table, a rule would read schema.table.
// Functions that run SQL text or read a table that a string names set it too.
//
// A table function whose name can't be resolved sets `unsafe` rather
// than going unsurfaced.
// Views and macros are not looked into: a scalar macro over a restricted
// table is readable by everyone with any read grant, a view by everyone with
// a grant for the view. Identifier folding here is ASCII-only.
//
// `columns` is the set of *unqualified* names of the columns the statement
// reads (lowercased, deduped). The special sentinel `"*"` signals "every
// column in the source": `SELECT *`, and every other way to read columns
// without their names (whole rows, `#2`, `t(a, b)`, NATURAL JOIN, …).
// Nothing is bound: a name counts for every table of the statement.
//
// `unsafe == true` means we couldn't parse the SQL (or it's a shape we
// don't handle yet). The caller MUST deny in this case to preserve the
// fail-closed invariant. `error` carries the parser detail for the audit
// row's `reason` field.
struct AuthzRequest {
	Action action = Action::Scan;
	std::vector<std::string> objects;
	std::vector<std::string> columns;
	bool unsafe = false;
	std::string error;
};

// Parse + classify a single incoming SQL string. Designed to be invoked
// from `quack_oauth_check_authorization` once per quack
// ConnectionRequestMessage. No I/O; `context` is asked only whether the
// first part of a two-part name is a database.
//
// Multi-statement SQL (`SELECT …; INSERT …;`) classifies on the FIRST
// statement and collects objects/columns from all of them -- the policy
// then evaluates each cell.
AuthzRequest InspectSql(duckdb::ClientContext &context, const std::string &query);

} // namespace quack_oauth
