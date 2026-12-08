#pragma once

#include <string>

#include "gw_errors.hpp"

namespace quack_oauth {

struct SqlGuardVerdict {
	bool allowed = true;
	GwError error = GwError::A011;
	std::string detail;
};

// IDENTITY-CONTRACT I4, deny by kind, for every principal (admins included). Parses `sql` with the
// DuckDB parser and walks the whole tree; a request that does not parse is refused (GW-A006).
SqlGuardVerdict CheckDenyByKind(const std::string &sql);

// True for names a client may never create or shadow: the two callbacks and anything named quack_*
// or quack_oauth_* (case-insensitive, any schema).
bool IsReservedObjectName(const std::string &name);

} // namespace quack_oauth
