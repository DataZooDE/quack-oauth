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

void UpdateTokenSecret(ClientContext &context, const TokenSecret &opened, const char *function,
                       const std::function<void(KeyValueSecret &)> &change) {
	const auto dropped = [&]() {
		return InvalidInputException("%s: SECRET '%s' was dropped during the request: the new tokens were not stored",
		                             function, duckdb_compat::Str(opened.kv->GetName()));
	};
	static std::mutex one_update; // two at the same time would be a conflict of their transactions
	std::lock_guard<std::mutex> guard(one_update);
	const auto update = [&](CatalogTransaction transaction) {
		const auto now = FindVersion(transaction, opened);
		if (!now.kv) {
			throw dropped();
		}
		auto updated = make_uniq<KeyValueSecret>(*now.kv);
		change(*updated);
		SecretManager::Get(context).RegisterSecret(transaction, std::move(updated),
		                                           OnCreateConflict::REPLACE_ON_CONFLICT, now.entry->persist_type,
		                                           now.entry->storage_mode);
	};
	if (!opened.in_query) {
		WithNewTransaction(context, update);
		return;
	}
	const auto committed = FindCommitted(context, opened);
	if (AllFields(committed) != opened.committed) { // before the conflict, which comes after a file was written
		if (!committed.kv) {
			throw dropped();
		}
		auto changed = *committed.kv;
		change(changed); // knows a better reason, perhaps
		throw InvalidInputException("%s: SECRET '%s' was changed by another session during the request: the new tokens "
		                            "were not stored",
		                            function, duckdb_compat::Str(opened.kv->GetName()));
	}
	update(CatalogTransaction::GetSystemCatalogTransaction(context));
}

} // namespace duckdb
