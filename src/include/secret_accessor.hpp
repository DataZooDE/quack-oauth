#pragma once

#include <functional>
#include <string>

#include "duckdb/main/client_context.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

namespace duckdb {

// RAII handle for a typed quack_oauth SECRET. Centralises the 6-line
// `SecretManager::Get + GetSystemCatalogTransaction + GetSecretByName +
// dynamic_cast + null-check + type-check` boilerplate that was duplicated
// across 9 call sites.
//
// `OpenSecret` throws `InvalidInputException` (the user-facing fail loud
// path) when the SECRET is missing, of the wrong shape, or of the wrong
// TYPE. Callers don't have to re-check.
//
// Lifetime: `entry` owns the underlying SecretEntry. `kv` is borrowed
// from `entry->secret` and is valid for the lifetime of `entry`. Don't
// let `entry` go out of scope while you're still reading through `kv`.
struct SecretAccessor {
	unique_ptr<SecretEntry> entry;
	const KeyValueSecret *kv = nullptr;

	// Reads a field; returns empty string if absent.
	string Get(const char *field) const;
	string Get(const string &field) const {
		return Get(field.c_str());
	}

	// True if the field is present (even as empty string).
	bool Has(const char *field) const;
};

// Look up `secret_name`, verify it is a TYPE=`expected_type` SECRET, and
// return an accessor. Errors raise with `fn_name_for_errors` (e.g.
// "quack_oauth_login") in the message so operators see which scalar
// failed.
SecretAccessor OpenSecret(ClientContext &context, const string &secret_name, const char *expected_type,
                          const char *fn_name_for_errors);

// Soft variant: never throws. Returns an accessor with `kv == nullptr`
// (and `Get(...)` returning empty string) when the SECRET is missing,
// wrong-shape, or wrong-type. Use for fail-soft lookups (e.g. the
// policy_table / audit_table fields on the server SECRET, where the
// caller wants to default-deny / skip silently rather than error).
SecretAccessor TryOpenSecret(ClientContext &context, const string &secret_name, const char *expected_type);

// A client secret whose tokens are about to be renewed.
struct TokenSecret : SecretAccessor {
	// Read and written with the transaction of the query: a transaction the user began, or a secret that only this
	// query can see. Otherwise it is the newest version, and a change counts at once for all sessions, whatever
	// becomes of the statement: the site does not take its tokens back either.
	bool in_query = false;
	string
	    committed; // with in_query: what the other sessions had when it was opened, all fields; empty: no such secret
};

// Like OpenSecret, for a TYPE quack_oauth SECRET.
TokenSecret OpenTokenSecret(ClientContext &context, const string &secret_name, const char *function);

// Changes the secret as it is now, which may be another version than the opened one; storage, persistence and scope
// stay. `change` gets it and returns why it is not the same secret any more, or nothing. Returns that, or that the
// secret was dropped; then nothing was written. Throws if it cannot be written.
string UpdateTokenSecret(ClientContext &context, const TokenSecret &opened,
                         const std::function<string(KeyValueSecret &)> &change);

} // namespace duckdb
