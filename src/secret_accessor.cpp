#include "secret_accessor.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"

#include "duckdb_compat.hpp"

#include <mutex>

namespace duckdb {

string SecretAccessor::Get(const char *field) const {
	if (kv == nullptr)
		return {};
	const auto it = kv->secret_map.find(field);
	return it != kv->secret_map.end() ? it->second.ToString() : string();
}

bool SecretAccessor::Has(const char *field) const {
	return kv != nullptr && kv->secret_map.find(field) != kv->secret_map.end();
}

SecretAccessor OpenSecret(ClientContext &context, const string &secret_name, const char *expected_type,
                          const char *fn_name_for_errors) {
	if (secret_name.empty()) {
		throw InvalidInputException("%s: secret name must be non-empty", fn_name_for_errors);
	}
	auto &secret_manager = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto entry = secret_manager.GetSecretByName(txn, secret_name);
	if (!entry) {
		throw InvalidInputException("%s: SECRET '%s' not found", fn_name_for_errors, secret_name);
	}
	const auto *kv = dynamic_cast<const KeyValueSecret *>(entry->secret.get());
	if (!kv) {
		throw InvalidInputException("%s: SECRET '%s' is not a key-value secret", fn_name_for_errors, secret_name);
	}
	if (expected_type != nullptr && kv->GetType() != expected_type) {
		throw InvalidInputException("%s: SECRET '%s' is not of TYPE %s (got '%s')", fn_name_for_errors, secret_name,
		                            expected_type, kv->GetType());
	}
	return SecretAccessor {std::move(entry), kv};
}

SecretAccessor TryOpenSecret(ClientContext &context, const string &secret_name, const char *expected_type) {
	if (secret_name.empty())
		return {};
	auto &secret_manager = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto entry = secret_manager.GetSecretByName(txn, secret_name);
	if (!entry)
		return {};
	const auto *kv = dynamic_cast<const KeyValueSecret *>(entry->secret.get());
	if (!kv)
		return {};
	if (expected_type != nullptr && kv->GetType() != expected_type)
		return {};
	return SecretAccessor {std::move(entry), kv};
}

// A transaction of its own, which sees what is committed now and commits what `work` changes.
static void WithNewTransaction(ClientContext &context, const std::function<void(CatalogTransaction)> &work) {
	Connection conn(*context.db);
	conn.context->RunFunctionInTransaction(
	    [&]() { work(CatalogTransaction::GetSystemCatalogTransaction(*conn.context)); });
}

static SecretAccessor FindVersion(CatalogTransaction transaction, const SecretAccessor &like) {
	auto &secret_manager = SecretManager::Get(transaction.GetContext());
	auto entry = secret_manager.GetSecretByName(transaction, duckdb_compat::Str(like.kv->GetName()),
	                                            duckdb_compat::Str(like.entry->storage_mode));
	const auto *kv = entry ? dynamic_cast<const KeyValueSecret *>(entry->secret.get()) : nullptr;
	if (!kv || kv->GetType() != like.kv->GetType()) {
		return {};
	}
	return SecretAccessor {std::move(entry), kv};
}

static SecretAccessor FindCommitted(ClientContext &context, const SecretAccessor &like) {
	SecretAccessor found;
	WithNewTransaction(context, [&](CatalogTransaction transaction) { found = FindVersion(transaction, like); });
	return found;
}

static string AllFields(const SecretAccessor &accessor) {
	return accessor.kv ? accessor.kv->ToString(SecretDisplayType::UNREDACTED) : string();
}

TokenSecret OpenTokenSecret(ClientContext &context, const string &secret_name, const char *function) {
	TokenSecret opened;
	static_cast<SecretAccessor &>(opened) = OpenSecret(context, secret_name, "quack_oauth", function);
	auto committed = FindCommitted(context, opened);
	if (context.transaction.IsAutoCommit() && committed.kv) {
		static_cast<SecretAccessor &>(opened) = std::move(committed);
	} else {
		opened.in_query = true;
		opened.committed = AllFields(committed);
	}
	return opened;
}

string UpdateTokenSecret(ClientContext &context, const TokenSecret &opened,
                         const std::function<string(KeyValueSecret &)> &change) {
	static const string DROPPED = "was dropped during the request";
	static std::mutex one_update; // two at the same time would be a conflict of their transactions
	std::lock_guard<std::mutex> guard(one_update);
	string problem;
	const auto update = [&](CatalogTransaction transaction) {
		const auto now = FindVersion(transaction, opened);
		if (!now.kv) {
			problem = DROPPED;
			return;
		}
		auto updated = make_uniq<KeyValueSecret>(*now.kv);
		problem = change(*updated);
		if (problem.empty() && AllFields({nullptr, updated.get()}) != AllFields(now)) {
			SecretManager::Get(context).RegisterSecret(transaction, std::move(updated),
			                                           OnCreateConflict::REPLACE_ON_CONFLICT, now.entry->persist_type,
			                                           now.entry->storage_mode);
		}
	};
	if (!opened.in_query) {
		try {
			WithNewTransaction(context, update);
		} catch (const std::exception &e) {
			if (ErrorData(e).Type() != ExceptionType::TRANSACTION) {
				throw;
			}
			WithNewTransaction(context, update); // somebody else changed it in the same moment
		}
		return problem;
	}
	const auto committed = FindCommitted(context, opened);
	if (AllFields(committed) != opened.committed) { // before the conflict, which may come after a file was written
		if (!committed.kv) {
			return DROPPED;
		}
		auto changed = *committed.kv;
		problem = change(changed);
		const bool done = AllFields({nullptr, &changed}) == AllFields(committed);
		return !problem.empty() || done ? problem : "was changed by another session during the request";
	}
	update(CatalogTransaction::GetSystemCatalogTransaction(context));
	return problem;
}

} // namespace duckdb
