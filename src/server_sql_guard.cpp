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
struct Walk {
	std::vector<std::string> functions; // lower-cased local names, scalar and table
	std::vector<std::string> created;   // lower-cased local names of CREATE targets
};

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
	    node, [&](duckdb::unique_ptr<ParsedExpression> &child) { WalkExpr(*child, walk); }, [](TableRef &) {});
}

void WalkCreate(duckdb::CreateInfo &info, Walk &walk) {
	walk.created.push_back(Lower(info.GetQualifiedName().Name().GetIdentifierName()));
	switch (info.type) {
	case duckdb::CatalogType::MACRO_ENTRY:
	case duckdb::CatalogType::TABLE_MACRO_ENTRY: {
		auto &macro_info = info.Cast<duckdb::CreateMacroInfo>();
		for (auto &macro : macro_info.macros) {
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
		break;
	}
	default:
		break;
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
		break;
	}
	case StatementType::CREATE_STATEMENT:
		WalkCreate(*stmt.Cast<duckdb::CreateStatement>().info, walk);
		break;
	case StatementType::CALL_STATEMENT:
		WalkExpr(*stmt.Cast<duckdb::CallStatement>().function, walk);
		break;
	case StatementType::EXPLAIN_STATEMENT:
		WalkStatement(*stmt.Cast<duckdb::ExplainStatement>().stmt, walk);
		break;
	case StatementType::PREPARE_STATEMENT:
		WalkStatement(*stmt.Cast<duckdb::PrepareStatement>().statement, walk);
		break;
	default:
		break;
	}
}

// Functions that start, stop or re-key the quack server (I0, I1). Denied for every principal.
const std::set<std::string> &ServerLifecycleFunctions() {
	static const std::set<std::string> names = {"quack_stop", "quack_serve"};
	return names;
}

} // namespace

bool IsReservedObjectName(const std::string &name) {
	auto lower = Lower(name);
	return lower.rfind("quack_", 0) == 0;
}

SqlGuardVerdict CheckDenyByKind(const std::string &sql) {
	SqlGuardVerdict verdict;
	duckdb::vector<duckdb::unique_ptr<SQLStatement>> statements;
	try {
		auto parser = duckdb::Parser::GetBuiltinParser();
		parser.ParseQuery(sql);
		statements = std::move(parser.statements);
	} catch (std::exception &) {
		verdict.allowed = false;
		verdict.error = GwError::A006;
		verdict.detail = "the SQL does not parse";
		return verdict;
	}
	for (auto &stmt : statements) {
		Walk walk;
		try {
			WalkStatement(*stmt, walk);
		} catch (std::exception &) {
			verdict.allowed = false;
			verdict.error = GwError::A006;
			verdict.detail = "the SQL could not be checked";
			return verdict;
		}
		for (auto &name : walk.created) {
			if (IsReservedObjectName(name)) {
				verdict.allowed = false;
				verdict.error = GwError::A011;
				verdict.detail = "objects named quack_* are reserved to the gateway";
				return verdict;
			}
		}
		for (auto &name : walk.functions) {
			if (ServerLifecycleFunctions().count(name)) {
				verdict.allowed = false;
				verdict.error = GwError::A011;
				verdict.detail = "starting or stopping the quack server is reserved to the gateway";
				return verdict;
			}
		}
	}
	return verdict;
}

} // namespace quack_oauth
