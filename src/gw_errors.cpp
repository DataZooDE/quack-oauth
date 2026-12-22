#include "gw_errors.hpp"

#include <mutex>

namespace quack_oauth {

namespace {

struct Entry {
	const char *id;
	const char *code;
	const char *what;
	const char *fix; // "%LOGIN%", "%CLI%" and "%CONFIG%" are replaced by the configured values
};

const Entry &Lookup(GwError e) {
	static const Entry entries[] = {
	    {"GW-A001", "unauthenticated", "no bearer token was sent",
	     "Sign in with `%LOGIN%` and use the ATTACH line it prints."},
	    {"GW-A002", "unauthenticated", "the token signature, issuer, algorithm or format is invalid",
	     "The token is not from an identity provider this gateway trusts. Run `%LOGIN%` again."},
	    {"GW-A003", "unauthenticated", "the token has expired",
	     "Your sign-in expired. Run `%LOGIN%` and ATTACH again."},
	    {"GW-A004", "unauthenticated", "the token was issued for another audience",
	     "The token was issued for another application. Sign in through `%LOGIN%`."},
	    {"GW-A005", "forbidden", "the policy does not allow this tool for this principal",
	     // Review F6 (erpl-gateway G4): until the gateway has a policies page. erpl-gateway's
	     // src/core/error_codes.inc carries the same text byte for byte with defaults; change both together.
	     "Ask a gateway admin to grant the tool: `policies.grants` in %CONFIG%, then "
	     "`%CLI% policies reload`."},
	    {"GW-A006", "forbidden", "this SQL is outside the allowed grammar",
	     "Call a pack tool: `FROM gw.<pack>.<tool>(...)` with literal arguments and simple filters. To count, "
	     "group or join, fetch the rows first (`CREATE TEMP TABLE t AS FROM gw.<pack>.<tool>(...)` calls the tool "
	     "once) and work on t. Raw SQL needs the admin role."},
	    {"GW-A007", "forbidden", "the request contains several statements", "Send one statement per request."},
	    {"GW-A008", "unauthenticated", "the session ended (expired, revoked or idle)",
	     "Your session ended. Sign in again and rerun the query."},
	    {"GW-A009", "unavailable", "the gateway is at its session limit",
	     "Close other sessions or ask the admin to raise `identity.max_sessions`."},
	    {"GW-A010", "unauthenticated", "the server token does not match",
	     "No client fix; the attempt was audited as a security event."},
	    {"GW-A011", "forbidden", "this function or statement is reserved to the gateway",
	     "This statement is reserved to the gateway itself."},
	    {"GW-A012", "unauthenticated", "the session has no bound principal",
	     "Reconnect: ATTACH again with a fresh token."},
	    {"GW-A013", "unavailable", "too many connection attempts from this source",
	     "Wait a minute and try again."},
	    {"GW-A014", "unauthenticated", "the token is not valid yet (issued in the future)",
	     "The clocks of the gateway host and the identity provider differ by more than `clock_skew_s`. "
	     "Sync the clocks (NTP)."},
	    {"GW-A015", "unavailable", "the identity provider's signing keys could not be fetched",
	     "Try again in a minute. If it persists, ask the gateway admin to run `%CLI% doctor`."},
	    {"GW-A016", "unavailable", "the gateway restarted recently",
	     "Try again in a few seconds with a fresh sign-in: run `%LOGIN%` and ATTACH again."},
	    {"GW-A020", "unavailable", "the quack callback settings are not the gateway's",
	     "Internal: the gateway refuses to serve. Report it and check the audit log."},
	};
	return entries[static_cast<int>(e)];
}

constexpr const char *kDefaultCommandName = "erpl-gateway";
constexpr const char *kDefaultConfigName = "gateway.yaml";

std::mutex &LoginMutex() {
	static std::mutex mu;
	return mu;
}

std::string &LoginCommand() {
	static std::string command = "erpl-gateway login <gateway>";
	return command;
}

std::string &CommandName() {
	static std::string command = kDefaultCommandName;
	return command;
}

std::string &ConfigName() {
	static std::string config = kDefaultConfigName;
	return config;
}

void ReplaceAll(std::string &text, const std::string &marker, const std::string &value) {
	size_t pos = 0;
	while ((pos = text.find(marker, pos)) != std::string::npos) {
		text.replace(pos, marker.size(), value);
		pos += value.size();
	}
}

} // namespace

const char *GwErrorId(GwError e) {
	return Lookup(e).id;
}

const char *GwErrorCode(GwError e) {
	return Lookup(e).code;
}

void SetGwLoginCommand(const std::string &command) {
	std::lock_guard<std::mutex> guard(LoginMutex());
	LoginCommand() = command;
}

void SetGwCommandName(const std::string &command) {
	std::lock_guard<std::mutex> guard(LoginMutex());
	CommandName() = command.empty() ? kDefaultCommandName : command;
}

void SetGwConfigName(const std::string &config) {
	std::lock_guard<std::mutex> guard(LoginMutex());
	ConfigName() = config.empty() ? kDefaultConfigName : config;
}

std::string GwErrorText(GwError e, const std::string &detail, const std::string &fix_override) {
	const auto &entry = Lookup(e);
	std::string fix = fix_override.empty() ? std::string(entry.fix) : fix_override;
	std::string login;
	std::string cli;
	std::string config;
	{
		std::lock_guard<std::mutex> guard(LoginMutex());
		login = LoginCommand();
		cli = CommandName();
		config = ConfigName();
	}
	ReplaceAll(fix, "%LOGIN%", login);
	ReplaceAll(fix, "%CLI%", cli);
	ReplaceAll(fix, "%CONFIG%", config);
	return std::string(entry.id) + " " + entry.code + ": " + (detail.empty() ? entry.what : detail) + " - " + fix;
}

} // namespace quack_oauth
