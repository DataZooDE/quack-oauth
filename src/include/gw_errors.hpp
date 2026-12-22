#pragma once

#include <string>

namespace quack_oauth {

// The gateway error catalogue (erpl-gateway IDENTITY-CONTRACT §4). Every denial in server-callback
// mode carries exactly one of these ids. The text a client sees is
//   GW-<id> <code>: <what> - <fix>
// with an ASCII separator (an em dash garbles in cp437/cp1252 consoles). `code` is the stable HLD
// §8 machine code; tests assert the id and the code, never the prose.
enum class GwError {
	A001, // no bearer token
	A002, // signature, issuer, algorithm or format invalid
	A003, // token expired
	A004, // wrong audience
	A005, // policy does not allow this tool
	A006, // non-admin SQL outside the grammar
	A007, // several statements in one request
	A008, // session ended during a query
	A009, // session cap reached
	A010, // server token mismatch at authn
	A011, // reserved to the gateway
	A012, // no bound principal
	A013, // connect rate limit (reserved until the G-M3 ingress)
	A014, // nbf in the future beyond skew
	A015, // the identity provider's keys could not be fetched (not in the v3 stub; see the PR)
	A016, // the gateway restarted recently: tokens issued before start + skew are refused (retry later)
	A020, // callback settings not ours, or drifted
};

// "GW-A002"
const char *GwErrorId(GwError e);
// "unauthenticated" | "forbidden" | "unavailable"
const char *GwErrorCode(GwError e);
// The full client-visible text. `detail`, when given, replaces the default <what>, and `fix` the
// default <fix> (where one denial needs a more specific fix; "%LOGIN%", "%CLI%" and "%CONFIG%" are
// substituted there too). Neither may carry a token, a connection id or raw validator output.
std::string GwErrorText(GwError e, const std::string &detail = std::string(), const std::string &fix = std::string());

// The login command, CLI command name, and config file name the fix texts point at. The gateway sets
// them once at start. Empty command/config names reset to their defaults ("erpl-gateway", "gateway.yaml").
void SetGwLoginCommand(const std::string &command);
void SetGwCommandName(const std::string &command);
void SetGwConfigName(const std::string &config);

} // namespace quack_oauth
