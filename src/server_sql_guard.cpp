#include "server_sql_guard.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <vector>

#include "duckdb/common/exception.hpp"
#include "duckdb/function/scalar_macro_function.hpp"
#include "duckdb/function/table_macro_function.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/parsed_data/copy_info.hpp"
#include "duckdb/parser/parsed_data/create_macro_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/create_view_info.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node.hpp"
#include "duckdb/parser/query_node/merge_query_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/statement/call_statement.hpp"
#include "duckdb/parser/statement/copy_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/explain_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/prepare_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/parser/column_definition.hpp"
#include "duckdb/parser/constraints/check_constraint.hpp"
#include "duckdb/parser/parsed_data/alter_info.hpp"
#include "duckdb/parser/parsed_data/alter_table_info.hpp"
#include "duckdb/parser/parsed_data/create_index_info.hpp"
#include "duckdb/parser/parsed_data/create_secret_info.hpp"
#include "duckdb/parser/parsed_data/create_type_info.hpp"
#include "duckdb/parser/parsed_data/drop_info.hpp"
#include "duckdb/parser/statement/alter_statement.hpp"
#include "duckdb/parser/statement/drop_statement.hpp"
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/comparison_expression.hpp"
#include "duckdb/parser/expression/conjunction_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/operator_expression.hpp"
#include "duckdb/parser/expression/star_expression.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/result_modifier.hpp"
#include "duckdb/common/types/value.hpp"

namespace quack_oauth {

namespace {

using duckdb::ParsedExpression;
using duckdb::QueryNode;
using duckdb::SQLStatement;
using duckdb::StatementType;
using duckdb::TableRef;

std::string Lower(const std::string &s) {
	std::string out(s);
	std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return std::tolower(c); });
	return out;
}

// What one statement touches, collected over the whole parse tree.
// The walker is an allowlist (security crew F8): every statement kind, CREATE kind, ALTER kind and
// constraint kind it does not fully walk sets `unchecked`, and the statement is refused (GW-A011).
struct Walk {
	std::vector<std::string> functions; // lower-cased local names, scalar and table
	std::vector<std::string> created;   // lower-cased names of CREATE, rename and DROP targets
	std::string unchecked;              // non-empty: something this walker does not understand
};

void Unchecked(Walk &walk, const std::string &what) {
	if (walk.unchecked.empty()) {
		walk.unchecked = what;
	}
}

void WalkNode(QueryNode &node, Walk &walk);

void WalkExpr(ParsedExpression &expr, Walk &walk) {
	if (expr.GetExpressionClass() == duckdb::ExpressionClass::FUNCTION) {
		auto &fn = expr.Cast<duckdb::FunctionExpression>();
		walk.functions.push_back(Lower(fn.GetQualifiedName().Name().GetIdentifierName()));
	} else if (expr.GetExpressionClass() == duckdb::ExpressionClass::SUBQUERY) {
		auto &sub = expr.Cast<duckdb::SubqueryExpression>();
		auto &select = sub.SubqueryMutable();
		if (select && select->node) {
			WalkNode(*select->node, walk);
		}
	}
	duckdb::ParsedExpressionIterator::EnumerateChildren(expr, [&](ParsedExpression &child) { WalkExpr(child, walk); });
}

void WalkNode(QueryNode &node, Walk &walk) {
	duckdb::ParsedExpressionIterator::EnumerateQueryNodeChildren(
	    node, [&](duckdb::unique_ptr<ParsedExpression> &child) { WalkExpr(*child, walk); },
	    [&](TableRef &ref) {
		    if (ref.type == duckdb::TableReferenceType::TABLE_FUNCTION) {
			    auto &fn_ref = ref.Cast<duckdb::TableFunctionRef>();
			    if (fn_ref.subquery && fn_ref.subquery->node) {
				    WalkNode(*fn_ref.subquery->node, walk);
			    }
		    }
	    });
}

void WalkStatement(SQLStatement &stmt, Walk &walk);

void WalkColumn(const duckdb::ColumnDefinition &column, Walk &walk) {
	walk.created.push_back(Lower(column.GetName().GetIdentifierName()));
	if (column.HasDefaultValue()) {
		WalkExpr(const_cast<ParsedExpression &>(column.DefaultValue()), walk);
	}
	if (column.Generated()) {
		WalkExpr(const_cast<ParsedExpression &>(column.GeneratedExpression()), walk);
	}
}

void WalkConstraint(duckdb::Constraint &constraint, Walk &walk) {
	switch (constraint.type) {
	case duckdb::ConstraintType::CHECK:
		WalkExpr(*constraint.Cast<duckdb::CheckConstraint>().expression, walk);
		break;
	case duckdb::ConstraintType::NOT_NULL:
	case duckdb::ConstraintType::UNIQUE:
	case duckdb::ConstraintType::FOREIGN_KEY:
		break; // column names only
	default:
		Unchecked(walk, "constraint kind");
	}
}

void WalkCreate(duckdb::CreateInfo &info, Walk &walk) {
	walk.created.push_back(Lower(info.GetQualifiedName().Name().GetIdentifierName()));
	switch (info.type) {
	case duckdb::CatalogType::SCHEMA_ENTRY:
	case duckdb::CatalogType::SEQUENCE_ENTRY:
		break; // names and constants only
	case duckdb::CatalogType::MACRO_ENTRY:
	case duckdb::CatalogType::TABLE_MACRO_ENTRY: {
		auto &macro_info = info.Cast<duckdb::CreateMacroInfo>();
		for (auto &macro : macro_info.macros) {
			for (auto &kv : macro->default_parameters) {
				if (kv.second) {
					WalkExpr(*kv.second, walk);
				}
			}
			if (macro->type == duckdb::MacroType::SCALAR_MACRO) {
				auto &scalar = macro->Cast<duckdb::ScalarMacroFunction>();
				if (scalar.expression) {
					WalkExpr(*scalar.expression, walk);
				}
			} else if (macro->type == duckdb::MacroType::TABLE_MACRO) {
				auto &table = macro->Cast<duckdb::TableMacroFunction>();
				if (table.query_node) {
					WalkNode(*table.query_node, walk);
				}
			} else {
				Unchecked(walk, "macro kind");
			}
		}
		break;
	}
	case duckdb::CatalogType::VIEW_ENTRY: {
		auto &view = info.Cast<duckdb::CreateViewInfo>();
		if (view.query && view.query->node) {
			WalkNode(*view.query->node, walk);
		}
		break;
	}
	case duckdb::CatalogType::TABLE_ENTRY: {
		auto &table = info.Cast<duckdb::CreateTableInfo>();
		if (table.query && table.query->node) {
			WalkNode(*table.query->node, walk);
		}
		for (auto &column : table.columns.Logical()) {
			WalkColumn(column, walk);
		}
		for (auto &constraint : table.constraints) {
			WalkConstraint(*constraint, walk);
		}
		break;
	}
	case duckdb::CatalogType::INDEX_ENTRY: {
		auto &index = info.Cast<duckdb::CreateIndexInfo>();
		for (auto &expr : index.expressions) {
			WalkExpr(*expr, walk);
		}
		for (auto &expr : index.parsed_expressions) {
			WalkExpr(*expr, walk);
		}
		break;
	}
	case duckdb::CatalogType::TYPE_ENTRY: {
		// CREATE TYPE ... AS ENUM (<query>) runs the query: the confirmed bypass. Refused outright.
		auto &type = info.Cast<duckdb::CreateTypeInfo>();
		if (type.query) {
			Unchecked(walk, "CREATE TYPE from a query");
		}
		break;
	}
	case duckdb::CatalogType::SECRET_ENTRY: {
		auto &secret = info.Cast<duckdb::CreateSecretInfo>();
		for (auto *expr : {secret.type.get(), secret.provider.get(), secret.scope.get()}) {
			if (expr) {
				WalkExpr(*expr, walk);
			}
		}
		for (auto &kv : secret.options) {
			if (kv.second) {
				WalkExpr(*kv.second, walk);
			}
		}
		break;
	}
	default:
		Unchecked(walk, "CREATE kind");
	}
}

void WalkAlter(duckdb::AlterInfo &info, Walk &walk) {
	if (info.type == duckdb::AlterType::ALTER_VIEW) {
		auto &view = info.Cast<duckdb::AlterViewInfo>();
		if (view.alter_view_type == duckdb::AlterViewType::RENAME_VIEW) {
			walk.created.push_back(Lower(view.Cast<duckdb::RenameViewInfo>().new_view_name.GetIdentifierName()));
			return;
		}
		Unchecked(walk, "ALTER VIEW kind");
		return;
	}
	if (info.type != duckdb::AlterType::ALTER_TABLE) {
		Unchecked(walk, "ALTER kind");
		return;
	}
	auto &table = info.Cast<duckdb::AlterTableInfo>();
	switch (table.alter_table_type) {
	case duckdb::AlterTableType::RENAME_TABLE:
		walk.created.push_back(Lower(table.Cast<duckdb::RenameTableInfo>().new_table_name.GetIdentifierName()));
		break;
	case duckdb::AlterTableType::RENAME_COLUMN:
		walk.created.push_back(Lower(table.Cast<duckdb::RenameColumnInfo>().new_name.GetIdentifierName()));
		break;
	case duckdb::AlterTableType::ADD_COLUMN:
		WalkColumn(table.Cast<duckdb::AddColumnInfo>().new_column, walk);
		break;
	case duckdb::AlterTableType::SET_DEFAULT: {
		auto &set_default = table.Cast<duckdb::SetDefaultInfo>();
		if (set_default.expression) {
			WalkExpr(*set_default.expression, walk);
		}
		break;
	}
	case duckdb::AlterTableType::ALTER_COLUMN_TYPE: {
		auto &change = table.Cast<duckdb::ChangeColumnTypeInfo>();
		if (change.expression) {
			WalkExpr(*change.expression, walk);
		}
		break;
	}
	case duckdb::AlterTableType::REMOVE_COLUMN:
	case duckdb::AlterTableType::SET_NOT_NULL:
	case duckdb::AlterTableType::DROP_NOT_NULL:
		break; // names only
	default:
		Unchecked(walk, "ALTER TABLE kind");
	}
}

void WalkStatement(SQLStatement &stmt, Walk &walk) {
	switch (stmt.type) {
	case StatementType::SELECT_STATEMENT:
		WalkNode(*stmt.Cast<duckdb::SelectStatement>().node, walk);
		break;
	case StatementType::INSERT_STATEMENT:
		WalkNode(*stmt.Cast<duckdb::InsertStatement>().node, walk);
		break;
	case StatementType::UPDATE_STATEMENT:
		WalkNode(*stmt.Cast<duckdb::UpdateStatement>().node, walk);
		break;
	case StatementType::DELETE_STATEMENT:
		WalkNode(*stmt.Cast<duckdb::DeleteStatement>().node, walk);
		break;
	case StatementType::MERGE_INTO_STATEMENT:
		WalkNode(*stmt.Cast<duckdb::MergeIntoStatement>().node, walk);
		break;
	case StatementType::COPY_STATEMENT: {
		auto &info = *stmt.Cast<duckdb::CopyStatement>().info;
		if (info.select_statement) {
			WalkNode(*info.select_statement, walk);
		}
		if (info.file_path_expression) {
			WalkExpr(*info.file_path_expression, walk);
		}
		for (auto &option : info.parsed_options) {
			if (option.second) {
				WalkExpr(*option.second, walk);
			}
		}
		break;
	}
	case StatementType::CREATE_STATEMENT:
		WalkCreate(*stmt.Cast<duckdb::CreateStatement>().info, walk);
		break;
	case StatementType::ALTER_STATEMENT:
		WalkAlter(*stmt.Cast<duckdb::AlterStatement>().info, walk);
		break;
	case StatementType::DROP_STATEMENT:
		walk.created.push_back(Lower(stmt.Cast<duckdb::DropStatement>().info->GetQualifiedName().Name().GetIdentifierName()));
		break;
	case StatementType::CALL_STATEMENT:
		WalkExpr(*stmt.Cast<duckdb::CallStatement>().function, walk);
		break;
	case StatementType::EXPLAIN_STATEMENT:
		WalkStatement(*stmt.Cast<duckdb::ExplainStatement>().stmt, walk);
		break;
	case StatementType::TRANSACTION_STATEMENT:
	case StatementType::ANALYZE_STATEMENT:
	case StatementType::VACUUM_STATEMENT:
		break; // no expressions
	default:
		Unchecked(walk, "statement kind");
	}
}

// I4, deny by kind (every principal). Lower-cased local function names.
const std::set<std::string> &DeniedFunctions() {
	static const std::set<std::string> names = {
	    // run SQL, or call a function named by a string
	    "query", "query_table", "json_execute_serialized_sql",
	    // external resources (destroy_external_resource runs `SELECT * FROM <name>(<payload>)`)
	    "create_external_resource", "destroy_external_resource", "register_external_resource",
	    "register_external_resource_type", "deregister_external_resource", "duckdb_external_resources",
	    "duckdb_external_resource_types",
	    // quack sessions and server lifecycle
	    "quack_active_connections", "quack_cancel", "quack_clear_cache", "quack_server_list", "quack_serve",
	    "quack_stop", "quack_generate_keys",
	    // logging and profiling
	    "enable_logging", "disable_logging", "truncate_duckdb_logs", "duckdb_logs", "duckdb_logs_parsed",
	    "duckdb_log_contexts", "enable_profiling", "disable_profiling", "enable_profile", "disable_profile",
	    "duckdb_profiling_settings"};
	return names;
}

std::string DeniedFunctionDetail(const std::string &name) {
	if (name == "quack_oauth_server_authenticate") {
		return "the authentication callback is called by quack only";
	}
	if (name == "quack_oauth_server_authorize") {
		return "the authorization callback is called by quack only";
	}
	return std::string();
}

// The quack_* prefix is reserved as a whole (F10): quack_query/quack_query_by_name would open
// outbound quack connections from the gateway, quack_check_token is a fail-open default callback,
// and a future quack function that lists sessions is denied before anyone reviews it. quack_oauth_*
// is covered by the same prefix.
bool IsDeniedFunction(const std::string &name) {
	return DeniedFunctions().count(name) || name.rfind("quack_", 0) == 0;
}

// Statement kinds refused for every principal (I4), with what the client is told.
const char *DeniedStatement(StatementType type) {
	switch (type) {
	case StatementType::PRAGMA_STATEMENT:
		return "PRAGMA and IMPORT DATABASE are reserved to the gateway";
	case StatementType::PREPARE_STATEMENT:
	case StatementType::EXECUTE_STATEMENT:
		return "PREPARE and EXECUTE are reserved to the gateway";
	case StatementType::LOAD_STATEMENT:
	case StatementType::UPDATE_EXTENSIONS_STATEMENT:
		return "INSTALL and LOAD are reserved to the gateway";
	case StatementType::ATTACH_STATEMENT:
	case StatementType::DETACH_STATEMENT:
	case StatementType::CONNECT_STATEMENT:
	case StatementType::DISCONNECT_STATEMENT:
		return "ATTACH, DETACH and CONNECT are reserved to the gateway";
	case StatementType::SET_STATEMENT:
	case StatementType::VARIABLE_SET_STATEMENT:
		return "SET and RESET are reserved to the gateway";
	case StatementType::EXTERNAL_RESOURCE_STATEMENT:
		return "external resources are reserved to the gateway";
	case StatementType::EXTENSION_STATEMENT:
	case StatementType::PASSTHROUGH_STATEMENT:
	case StatementType::MULTI_STATEMENT:
	case StatementType::RELATION_STATEMENT:
	case StatementType::LOGICAL_PLAN_STATEMENT:
	case StatementType::INVALID_STATEMENT:
		return "this statement is reserved to the gateway";
	default:
		return nullptr;
	}
}

SqlGuardVerdict Deny(GwError error, std::string detail) {
	SqlGuardVerdict verdict;
	verdict.allowed = false;
	verdict.error = error;
	verdict.detail = std::move(detail);
	return verdict;
}

// ---- §3 grammar -------------------------------------------------------------------------------

bool IsLiteral(ParsedExpression &expr) {
	auto cls = expr.GetExpressionClass();
	if (cls == duckdb::ExpressionClass::CONSTANT || cls == duckdb::ExpressionClass::PARAMETER) {
		return true;
	}
	// a negative number parses as a unary minus over a constant
	if (cls == duckdb::ExpressionClass::FUNCTION) {
		auto &fn = expr.Cast<duckdb::FunctionExpression>();
		auto &args = fn.GetArguments();
		return fn.IsOperator() && fn.GetQualifiedName().Name().GetIdentifierName() == "-" && args.size() == 1 &&
		       args[0].GetExpression().GetExpressionClass() == duckdb::ExpressionClass::CONSTANT;
	}
	return false;
}

bool IsColumn(ParsedExpression &expr) {
	return expr.GetExpressionClass() == duckdb::ExpressionClass::COLUMN_REF;
}

bool IsColumnOrLiteral(ParsedExpression &expr) {
	return IsColumn(expr) || IsLiteral(expr);
}

// Filter: column references, constants, comparisons, AND/OR/NOT, IS [NOT] NULL, IN (constants), LIKE.
bool IsSimpleFilter(ParsedExpression &expr) {
	switch (expr.GetExpressionClass()) {
	case duckdb::ExpressionClass::COLUMN_REF:
	case duckdb::ExpressionClass::CONSTANT:
	case duckdb::ExpressionClass::PARAMETER:
		return true;
	case duckdb::ExpressionClass::COMPARISON: {
		auto &cmp = expr.Cast<duckdb::ComparisonExpression>();
		switch (expr.GetExpressionType()) {
		case duckdb::ExpressionType::COMPARE_EQUAL:
		case duckdb::ExpressionType::COMPARE_NOTEQUAL:
		case duckdb::ExpressionType::COMPARE_LESSTHAN:
		case duckdb::ExpressionType::COMPARE_GREATERTHAN:
		case duckdb::ExpressionType::COMPARE_LESSTHANOREQUALTO:
		case duckdb::ExpressionType::COMPARE_GREATERTHANOREQUALTO:
			return IsColumnOrLiteral(*cmp.LeftMutable()) && IsColumnOrLiteral(*cmp.RightMutable());
		default:
			return false;
		}
	}
	case duckdb::ExpressionClass::CONJUNCTION: {
		auto &conj = expr.Cast<duckdb::ConjunctionExpression>();
		for (auto &child : conj.GetChildrenMutable()) {
			if (!IsSimpleFilter(*child)) {
				return false;
			}
		}
		return true;
	}
	case duckdb::ExpressionClass::OPERATOR: {
		auto &op = expr.Cast<duckdb::OperatorExpression>();
		auto &children = op.GetChildrenMutable();
		switch (expr.GetExpressionType()) {
		case duckdb::ExpressionType::OPERATOR_NOT:
			return children.size() == 1 && IsSimpleFilter(*children[0]);
		case duckdb::ExpressionType::OPERATOR_IS_NULL:
		case duckdb::ExpressionType::OPERATOR_IS_NOT_NULL:
			return children.size() == 1 && IsColumnOrLiteral(*children[0]);
		case duckdb::ExpressionType::COMPARE_IN:
		case duckdb::ExpressionType::COMPARE_NOT_IN: {
			if (children.size() < 2 || !IsColumnOrLiteral(*children[0])) {
				return false;
			}
			for (size_t i = 1; i < children.size(); i++) {
				if (!IsLiteral(*children[i])) {
					return false;
				}
			}
			return true;
		}
		default:
			return false;
		}
	}
	case duckdb::ExpressionClass::FUNCTION: {
		auto &fn = expr.Cast<duckdb::FunctionExpression>();
		auto name = fn.GetQualifiedName().Name().GetIdentifierName();
		auto &args = fn.GetArgumentsMutable();
		bool like = name == "~~" || name == "!~~" || name == "~~*" || name == "!~~*";
		return like && fn.GetQualifiedName().Schema().empty() && args.size() == 2 && !args[0].HasName() &&
		       !args[1].HasName() && IsColumnOrLiteral(*args[0].GetExpressionMutable()) &&
		       IsLiteral(*args[1].GetExpressionMutable());
	}
	default:
		return false;
	}
}

// `<pack>.<tool>(<literals>)`: a plain function call, schema-qualified, no catalog, literal args.
bool IsToolCall(ParsedExpression &expr, GrammarVerdict &out) {
	if (expr.GetExpressionClass() != duckdb::ExpressionClass::FUNCTION) {
		return false;
	}
	auto &fn = expr.Cast<duckdb::FunctionExpression>();
	auto &qn = fn.GetQualifiedName();
	if (fn.IsOperator() || fn.Distinct() || fn.Filter() || (fn.OrderBy() && !fn.OrderBy()->orders.empty()) || fn.ExportState() || !qn.Catalog().empty() ||
	    qn.Schema().empty()) {
		return false;
	}
	for (auto &arg : fn.GetArgumentsMutable()) {
		if (!IsLiteral(*arg.GetExpressionMutable())) {
			out.detail = "tool arguments must be literals or ? parameters";
			return false;
		}
	}
	out.pack = qn.Schema().GetIdentifierName();
	out.tool = qn.Name().GetIdentifierName();
	return true;
}

GrammarVerdict CheckSelect(duckdb::SelectStatement &select) {
	GrammarVerdict verdict;
	auto &node_p = *select.node;
	if (node_p.type != duckdb::QueryNodeType::SELECT_NODE) {
		verdict.detail = "set operations are not allowed";
		return verdict;
	}
	auto &node = node_p.Cast<duckdb::SelectNode>();
	if (!node.cte_map.map.empty()) {
		verdict.detail = "CTEs are not allowed";
		return verdict;
	}
	if (!node.groups.group_expressions.empty() || !node.groups.grouping_sets.empty() || node.having || node.qualify ||
	    node.sample || node.aggregate_handling != duckdb::AggregateHandling::STANDARD_HANDLING) {
		verdict.detail = "GROUP BY, HAVING, QUALIFY and SAMPLE are not allowed";
		return verdict;
	}
	for (auto &col : node.select_list) {
		if (IsColumn(*col)) {
			continue;
		}
		if (col->GetExpressionClass() == duckdb::ExpressionClass::STAR) {
			auto &star = col->Cast<duckdb::StarExpression>();
			if (star.ExcludeList().empty() && star.ReplaceList().empty() && star.RenameList().empty() &&
			    !star.Expression() && !star.IsColumnsMutable()) {
				continue;
			}
		}
		verdict.detail = "only column names may be selected";
		return verdict;
	}
	if (!node.from_table || node.from_table->type != duckdb::TableReferenceType::TABLE_FUNCTION) {
		verdict.detail = "the FROM clause must be one tool call";
		return verdict;
	}
	auto &ref = node.from_table->Cast<duckdb::TableFunctionRef>();
	if (ref.subquery || ref.sample || !IsToolCall(*ref.function, verdict)) {
		if (verdict.detail.empty()) {
			verdict.detail = "the FROM clause must be one tool call";
		}
		return verdict;
	}
	if (node.where_clause && !IsSimpleFilter(*node.where_clause)) {
		verdict.detail = "the filter may only compare columns with literals";
		return verdict;
	}
	for (auto &modifier : node.modifiers) {
		if (modifier->type == duckdb::ResultModifierType::ORDER_MODIFIER) {
			for (auto &order : modifier->Cast<duckdb::OrderModifier>().orders) {
				if (!IsColumn(*order.expression)) {
					verdict.detail = "ORDER BY takes column names only";
					return verdict;
				}
			}
		} else if (modifier->type == duckdb::ResultModifierType::LIMIT_MODIFIER) {
			auto &limit = modifier->Cast<duckdb::LimitModifier>();
			if (limit.offset || !limit.limit || limit.limit->GetExpressionClass() != duckdb::ExpressionClass::CONSTANT) {
				verdict.detail = "LIMIT takes one number";
				return verdict;
			}
		} else {
			verdict.detail = "DISTINCT and other modifiers are not allowed";
			return verdict;
		}
	}
	verdict.kind = GrammarVerdict::Kind::ToolCall;
	verdict.detail.clear();
	return verdict;
}

// ---- pinned introspection (quack 3bc63c0, quack_catalog.cpp) -----------------------------------

const char *kSchemasQuery = R"(
WITH RECURSIVE schema_tree AS (
	SELECT oid, database_name, [schema_name] AS schema_path
	FROM duckdb_schemas()
	WHERE parent_schema_oid IS NULL
	UNION ALL
	SELECT nested.oid, nested.database_name, list_append(parent.schema_path, nested.schema_name)
	FROM duckdb_schemas() nested
	JOIN schema_tree parent ON nested.parent_schema_oid = parent.oid
)
SELECT oid, database_name, schema_path, current_database()
FROM schema_tree
WHERE database_name NOT IN ('system', 'temp')
ORDER BY (database_name = current_database()) DESC, database_name, length(schema_path), schema_path
	)";

const char *kTablesQuery = R"(
SELECT schema_oid, sql, 'table'
FROM duckdb_tables()
UNION ALL
SELECT schema_oid, view_name, 'view'
FROM duckdb_views()
	)";

std::string Normalized(SQLStatement &statement) {
	return statement.ToString();
}

const std::vector<std::string> &PinnedNormalized() {
	static const std::vector<std::string> pinned = [] {
		std::vector<std::string> result;
		for (auto &text : PinnedIntrospectionTexts()) {
			ParsedStatements statements;
			if (!ParseRequest(text, statements) || statements.size() != 1) {
				throw duckdb::InternalException("quack_oauth: a pinned introspection statement does not parse");
			}
			result.push_back(Normalized(*statements[0]));
		}
		return result;
	}();
	return pinned;
}

std::string SqlStringList(const std::vector<std::string> &values) {
	if (values.empty()) {
		return "NULL";
	}
	std::string out;
	for (auto &value : values) {
		out += (out.empty() ? "" : ", ") + duckdb::Value(value).ToSQLString();
	}
	return out;
}

} // namespace

bool ParseRequest(const std::string &sql, ParsedStatements &out) {
	out.clear();
	try {
		auto parser = duckdb::Parser::GetBuiltinParser();
		parser.ParseQuery(sql);
		for (auto &statement : parser.statements) {
			out.push_back(std::move(statement));
		}
		return true;
	} catch (std::exception &) {
		out.clear();
		return false;
	}
}

bool IsReservedObjectName(const std::string &name) {
	auto lower = Lower(name);
	return lower.rfind("quack_", 0) == 0;
}

SqlGuardVerdict CheckDenyByKind(const ParsedStatements &statements) {
	for (auto &stmt : statements) {
		std::vector<SQLStatement *> pending {stmt.get()};
		// EXPLAIN wraps another statement: check the inner one's kind too.
		while (pending.back()->type == StatementType::EXPLAIN_STATEMENT) {
			pending.push_back(pending.back()->Cast<duckdb::ExplainStatement>().stmt.get());
		}
		for (auto *s : pending) {
			if (auto detail = DeniedStatement(s->type)) {
				return Deny(GwError::A011, detail);
			}
		}
		Walk walk;
		try {
			WalkStatement(*stmt, walk);
		} catch (std::exception &) {
			Unchecked(walk, "parse tree the walker cannot traverse");
		}
		if (!walk.unchecked.empty()) {
			return Deny(GwError::A011, "not checked by the gateway: " + walk.unchecked);
		}
		for (auto &name : walk.created) {
			if (IsReservedObjectName(name)) {
				return Deny(GwError::A011, "objects named quack_* are reserved to the gateway");
			}
		}
		for (auto &name : walk.functions) {
			if (IsDeniedFunction(name)) {
				auto verdict = Deny(GwError::A011, "reserved function " + name);
				verdict.client_what = DeniedFunctionDetail(name);
				return verdict;
			}
		}
	}
	return SqlGuardVerdict();
}

SqlGuardVerdict CheckDenyByKind(const std::string &sql) {
	ParsedStatements statements;
	if (!ParseRequest(sql, statements)) {
		return Deny(GwError::A006, "the SQL does not parse");
	}
	return CheckDenyByKind(statements);
}

GrammarVerdict CheckNonAdminGrammar(SQLStatement &statement) {
	GrammarVerdict verdict;
	try {
		switch (statement.type) {
		case StatementType::TRANSACTION_STATEMENT:
			verdict.kind = GrammarVerdict::Kind::Transaction;
			return verdict;
		case StatementType::SELECT_STATEMENT:
			return CheckSelect(statement.Cast<duckdb::SelectStatement>());
		case StatementType::CALL_STATEMENT: {
			if (IsToolCall(*statement.Cast<duckdb::CallStatement>().function, verdict)) {
				verdict.kind = GrammarVerdict::Kind::ToolCall;
				verdict.detail.clear();
			} else if (verdict.detail.empty()) {
				verdict.detail = "CALL takes one tool call";
			}
			return verdict;
		}
		default:
			verdict.detail = "only tool calls and transactions are allowed";
			return verdict;
		}
	} catch (std::exception &) {
		verdict = GrammarVerdict();
		verdict.detail = "the SQL could not be checked";
		return verdict;
	}
}

const std::vector<std::string> &PinnedIntrospectionTexts() {
	static const std::vector<std::string> texts = {kSchemasQuery, kTablesQuery};
	return texts;
}

int MatchIntrospection(SQLStatement &statement) {
	auto normalized = Normalized(statement);
	auto &pinned = PinnedNormalized();
	for (size_t i = 0; i < pinned.size(); i++) {
		if (pinned[i] == normalized) {
			return static_cast<int>(i);
		}
	}
	return -1;
}

std::string RewriteIntrospection(int index, const std::vector<std::string> &packs) {
	auto list = SqlStringList(packs);
	if (index == 0) {
		// Same columns and order as quack's; only the principal's pack schemas (top level).
		return std::string(R"(
WITH RECURSIVE schema_tree AS (
	SELECT oid, database_name, [schema_name] AS schema_path
	FROM duckdb_schemas()
	WHERE parent_schema_oid IS NULL AND schema_name IN ()") +
		       list + R"()
	UNION ALL
	SELECT nested.oid, nested.database_name, list_append(parent.schema_path, nested.schema_name)
	FROM duckdb_schemas() nested
	JOIN schema_tree parent ON nested.parent_schema_oid = parent.oid
)
SELECT oid, database_name, schema_path, current_database()
FROM schema_tree
WHERE database_name = current_database()
ORDER BY (database_name = current_database()) DESC, database_name, length(schema_path), schema_path
)";
	}
	// Tables and views of those schemas only: none of the gateway's own objects.
	return "SELECT schema_oid, sql, 'table' FROM duckdb_tables() WHERE database_name = current_database() AND "
	       "schema_name IN (" +
	       list +
	       ") UNION ALL SELECT schema_oid, view_name, 'view' FROM duckdb_views() WHERE database_name = "
	       "current_database() AND NOT internal AND schema_name IN (" +
	       list + ")";
}

std::string FindDeniedInPlan(duckdb::LogicalOperator &, bool) {
	return std::string(); // RED stub
}

} // namespace quack_oauth
