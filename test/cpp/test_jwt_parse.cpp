#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string>

#include "jwt_parse.hpp"

using quack_oauth::JwtParsed;
using quack_oauth::ParseJwt;

namespace {

// Header  : {"alg":"RS256","typ":"JWT","kid":"key-1"}
// Payload : {"sub":"alice","iss":"https://idp.example","aud":"api://quack",
//            "exp":1735689600,"iat":1735686000,"nbf":1735685940,
//            "scope":"openid quack:read"}
// Signature: arbitrary -- parse-only path does not verify.
constexpr const char *kFixtureStringAud =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0."
    "eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vaWRwLmV4YW1wbGUiLCJhdWQiOiJhcGk6Ly9xdWFjayIs"
    "ImV4cCI6MTczNTY4OTYwMCwiaWF0IjoxNzM1Njg2MDAwLCJuYmYiOjE3MzU2ODU5NDAsInNjb3BlIjoib3Bl"
    "bmlkIHF1YWNrOnJlYWQifQ.sig";

// Header  : {"alg":"RS256","typ":"JWT","kid":"key-2"}
// Payload : {"sub":"bob","iss":"https://login.microsoftonline.com/tid/v2.0",
//            "aud":["api://quack","api://other"],
//            "exp":1735689600,"scp":["quack.read","quack.write"]}
constexpr const char *kFixtureArrayAudEntra =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yIn0."
    "eyJzdWIiOiJib2IiLCJpc3MiOiJodHRwczovL2xvZ2luLm1pY3Jvc29mdG9ubGluZS5jb20vdGlkL3YyLjAi"
    "LCJhdWQiOlsiYXBpOi8vcXVhY2siLCJhcGk6Ly9vdGhlciJdLCJleHAiOjE3MzU2ODk2MDAsInNjcCI6WyJx"
    "dWFjay5yZWFkIiwicXVhY2sud3JpdGUiXX0.sig";

// Header  : {"alg":"RS256","typ":"JWT","kid":"key-3"}
// Payload : {"sub":"sp-12345","iss":"https://login.microsoftonline.com/tid/v2.0",
//            "aud":"api://quack","exp":1735689600,
//            "roles":["quack.access","quack.admin"]}
//
// Shape Entra returns for client_credentials (app-only) tokens: NO
// `scope`/`scp`, just `roles`. The Principal builder keeps them in
// `Principal::roles`; the policy table's `any_scope` predicate matches them
// explicitly through that field.
constexpr const char *kFixtureRolesOnlyEntraAppOnly =
    "eyJhbGciOiAiUlMyNTYiLCAidHlwIjogIkpXVCIsICJraWQiOiAia2V5LTMifQ."
    "eyJzdWIiOiAic3AtMTIzNDUiLCAiaXNzIjogImh0dHBzOi8vbG9naW4ubWljcm9zb2Z0b25saW5lLmNvbS90"
    "aWQvdjIuMCIsICJhdWQiOiAiYXBpOi8vcXVhY2siLCAiZXhwIjogMTczNTY4OTYwMCwgInJvbGVzIjogWyJx"
    "dWFjay5hY2Nlc3MiLCAicXVhY2suYWRtaW4iXX0.sig";

// Header  : {"alg":"RS256","typ":"JWT","kid":"key-4"}
// Payload : {"sub":"carol","iss":"https://login.microsoftonline.com/tid/v2.0",
//            "aud":"api://quack","exp":1735689600,"scope":"openid quack:read",
//            "scp":["quack.read"],"roles":["quack.admin"]}
//
// A token carrying all three: the Principal keeps `roles` apart from the
// scopes (`scope` space-split, then `scp[]`).
constexpr const char *kFixtureRolesAndScopes =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS00In0."
    "eyJzdWIiOiJjYXJvbCIsImlzcyI6Imh0dHBzOi8vbG9naW4ubWljcm9zb2Z0b25saW5lLmNvbS90aWQvdjIuMCIs"
    "ImF1ZCI6ImFwaTovL3F1YWNrIiwiZXhwIjoxNzM1Njg5NjAwLCJzY29wZSI6Im9wZW5pZCBxdWFjazpyZWFkIiwi"
    "c2NwIjpbInF1YWNrLnJlYWQiXSwicm9sZXMiOlsicXVhY2suYWRtaW4iXX0.sig";

bool ContainsAudience(const JwtParsed &p, const std::string &needle) {
	return std::find(p.audience.begin(), p.audience.end(), needle) != p.audience.end();
}

bool ContainsScope(const JwtParsed &p, const std::string &needle) {
	return std::find(p.scp.begin(), p.scp.end(), needle) != p.scp.end();
}

bool ContainsRole(const JwtParsed &p, const std::string &needle) {
	return std::find(p.roles.begin(), p.roles.end(), needle) != p.roles.end();
}

} // namespace

TEST_CASE("ParseJwt extracts header claims (alg, kid, typ)", "[jwt][parse]") {
	const auto p = ParseJwt(kFixtureStringAud);
	REQUIRE(p.has_value());
	CHECK(p->alg == "RS256");
	CHECK(p->kid == "key-1");
	CHECK(p->typ == "JWT");
}

TEST_CASE("ParseJwt extracts payload claims (sub, iss, exp, iat, nbf, scope)", "[jwt][parse]") {
	const auto p = ParseJwt(kFixtureStringAud);
	REQUIRE(p.has_value());
	CHECK(p->subject == "alice");
	CHECK(p->issuer == "https://idp.example");
	CHECK(p->exp == 1735689600);
	CHECK(p->iat == 1735686000);
	CHECK(p->nbf == 1735685940);
	CHECK(p->scope == "openid quack:read");
}

TEST_CASE("ParseJwt handles single-string audience", "[jwt][parse][aud]") {
	const auto p = ParseJwt(kFixtureStringAud);
	REQUIRE(p.has_value());
	REQUIRE(p->audience.size() == 1);
	CHECK(p->audience[0] == "api://quack");
}

TEST_CASE("ParseJwt handles array-shaped audience (Entra-style)", "[jwt][parse][aud]") {
	const auto p = ParseJwt(kFixtureArrayAudEntra);
	REQUIRE(p.has_value());
	REQUIRE(p->audience.size() == 2);
	CHECK(ContainsAudience(*p, "api://quack"));
	CHECK(ContainsAudience(*p, "api://other"));
}

TEST_CASE("ParseJwt extracts Entra-style scp[] array", "[jwt][parse][scope]") {
	const auto p = ParseJwt(kFixtureArrayAudEntra);
	REQUIRE(p.has_value());
	REQUIRE(p->scp.size() == 2);
	CHECK(ContainsScope(*p, "quack.read"));
	CHECK(ContainsScope(*p, "quack.write"));
	// scope (space-delimited) is absent on the Entra fixture.
	CHECK(p->scope.empty());
}

TEST_CASE("ParseJwt extracts Entra app-only `roles` claim", "[jwt][parse][roles][entra]") {
	const auto p = ParseJwt(kFixtureRolesOnlyEntraAppOnly);
	REQUIRE(p.has_value());
	REQUIRE(p->roles.size() == 2);
	CHECK(ContainsRole(*p, "quack.access"));
	CHECK(ContainsRole(*p, "quack.admin"));
	// App-only tokens don't have scope/scp.
	CHECK(p->scope.empty());
	CHECK(p->scp.empty());
}

TEST_CASE("ParseJwt returns nullopt for malformed tokens", "[jwt][parse][error]") {
	CHECK_FALSE(ParseJwt("").has_value());
	CHECK_FALSE(ParseJwt("not-a-jwt").has_value());
	CHECK_FALSE(ParseJwt("only.two").has_value());
	CHECK_FALSE(ParseJwt("a.b.c.d").has_value());
	// Three segments but header is not base64url of valid JSON.
	CHECK_FALSE(ParseJwt("!!!.bbb.ccc").has_value());
}

TEST_CASE("ParseJwt returns nullopt when header is not JSON", "[jwt][parse][error]") {
	// "notjson" base64url-encoded
	CHECK_FALSE(ParseJwt("bm90anNvbg.eyJzdWIiOiJhIn0.sig").has_value());
}

TEST_CASE("StripBearerPrefix normalizes Authorization headers and tokens", "[jwt][bearer]") {
	CHECK(quack_oauth::StripBearerPrefix("Bearer eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("bearer eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("BEARER eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer   eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer \t eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer\r\neyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer\neyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer\reyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("  Bearer eyJhbGciOi...") == "eyJhbGciOi...");

	CHECK(quack_oauth::StripBearerPrefix("Bearer") == "");
	CHECK(quack_oauth::StripBearerPrefix("  Bearer  ") == "");
	CHECK(quack_oauth::StripBearerPrefix("BearerXYZ") == "BearerXYZ");
	CHECK(quack_oauth::StripBearerPrefix("eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("  eyJhbGciOi...") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer eyJhbGciOi...  ") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer eyJhbGciOi...\t ") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("bearer eyJhbGciOi...\t") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer eyJhbGciOi...\f") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("Bearer\veyJhbGciOi...\v") == "eyJhbGciOi...");
	CHECK(quack_oauth::StripBearerPrefix("   ") == "");
	CHECK(quack_oauth::StripBearerPrefix("") == "");
}

TEST_CASE("PrincipalFromJwt keeps roles apart from scopes", "[jwt][parse][roles][scope]") {
	const auto p = ParseJwt(kFixtureRolesAndScopes);
	REQUIRE(p.has_value());
	const auto principal = quack_oauth::PrincipalFromJwt(*p);
	CHECK(principal.subject == "carol");
	CHECK(principal.issuer == "https://login.microsoftonline.com/tid/v2.0");
	CHECK(principal.exp == 1735689600);
	CHECK(principal.roles == std::vector<std::string> {"quack.admin"});
	CHECK(principal.scopes == std::vector<std::string> {"openid", "quack:read", "quack.read"});
	CHECK(quack_oauth::ScopesFromJwt(*p) == principal.scopes);
}

TEST_CASE("PrincipalFromJwt: an app-only token has roles and no scopes", "[jwt][parse][roles][entra]") {
	const auto p = ParseJwt(kFixtureRolesOnlyEntraAppOnly);
	REQUIRE(p.has_value());
	const auto principal = quack_oauth::PrincipalFromJwt(*p);
	CHECK(principal.roles == std::vector<std::string> {"quack.access", "quack.admin"});
	CHECK(principal.scopes.empty());
}

TEST_CASE("ScopesFromJwt splits `scope` on runs of spaces", "[jwt][parse][scope]") {
	JwtParsed p;
	p.scope = "  a  b ";
	p.scp = {"c"};
	CHECK(quack_oauth::ScopesFromJwt(p) == std::vector<std::string> {"a", "b", "c"});
}
