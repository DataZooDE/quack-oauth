#include "github_check.hpp"

#include <cstdint>
#include <sstream>
#include <string>

#define PICOJSON_USE_INT64
#include <picojson/picojson.h>

namespace quack_oauth {

static std::string JsonEscape(std::string_view s) {
	std::string out;
	out.reserve(s.size() + 2);
	for (char c : s) {
		switch (c) {
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\b':
			out += "\\b";
			break;
		case '\f':
			out += "\\f";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (static_cast<unsigned char>(c) < 0x20) {
				char buf[8];
				std::snprintf(buf, sizeof(buf), "\\u%04x", c);
				out += buf;
			} else {
				out += c;
			}
		}
	}
	return out;
}

std::optional<Principal> ParseGithubCheckResponse(std::string_view json) {
	if (json.empty())
		return std::nullopt;
	picojson::value v;
	const std::string err = picojson::parse(v, std::string(json));
	if (!err.empty() || !v.is<picojson::object>())
		return std::nullopt;
	const auto &obj = v.get<picojson::object>();

	// `user.id` is the only mandatory field per R-S-13's mapping.
	const auto user_it = obj.find("user");
	if (user_it == obj.end() || !user_it->second.is<picojson::object>()) {
		return std::nullopt;
	}
	const auto &user = user_it->second.get<picojson::object>();
	const auto id_it = user.find("id");
	if (id_it == user.end())
		return std::nullopt;

	Principal p;
	if (id_it->second.is<std::int64_t>()) {
		p.subject = "gh:" + std::to_string(id_it->second.get<std::int64_t>());
	} else if (id_it->second.is<double>()) {
		p.subject = "gh:" + std::to_string(static_cast<std::int64_t>(id_it->second.get<double>()));
	} else if (id_it->second.is<std::string>()) {
		p.subject = "gh:" + id_it->second.get<std::string>();
	} else {
		return std::nullopt;
	}

	// issuer is conceptually "github"; we tag it with the API host so
	// the audit log distinguishes GitHub from other IdPs.
	p.issuer = "https://api.github.com";

	// scopes: a JSON array of strings.
	const auto scopes_it = obj.find("scopes");
	if (scopes_it != obj.end() && scopes_it->second.is<picojson::array>()) {
		for (const auto &s : scopes_it->second.get<picojson::array>()) {
			if (s.is<std::string>()) {
				p.scopes.push_back(s.get<std::string>());
			}
		}
	}

	// `expires_at` is ISO 8601 -- we don't parse it into p.exp here (the
	// existing pipeline expects unix seconds; GitHub's expiry is best
	// surfaced via the audit_table rather than the principal-expiry path).
	return p;
}

VerifyResult ValidateTokenViaGithubCheck(std::string_view token, const VerifyOptions &opts, GithubContext &ctx,
                                         Principal *out_principal) {
	if (token.empty())
		return VerifyResult::Malformed;

	// Short-circuit on cache hit. The cache key is a SHA-256 over the token
	// and this configuration, so we never compare raw tokens (R-N-2). The TTL was capped at the
	// principal's exp on Store -- but GitHub's check-token response uses
	// ISO-8601 `expires_at` which we don't parse into unix seconds, so
	// Principal.exp stays 0 and the cache falls back to the default TTL
	// (`quack_oauth_introspect_cache_s`, 30s by default). That's a fine
	// upper bound: a revoked token surfaces as a cache miss within 30s.
	const auto key = DecisionCache::KeyOf({"github_check", ctx.check_url, ctx.client_id, "", "", token});
	if (const auto cached = ctx.decision_cache.Lookup(key, opts.now_s)) {
		if (out_principal != nullptr) {
			*out_principal = *cached;
		}
		return VerifyResult::Ok;
	}

	IHttpClient::PostRequest req;
	req.url = ctx.check_url;
	req.content_type = "application/json";
	req.basic_user = ctx.client_id;
	req.basic_pass = ctx.client_secret;
	req.secrets = {std::string(token)};
	{
		std::ostringstream body;
		body << R"({"access_token":")" << JsonEscape(token) << R"("})";
		req.body = body.str();
	}

	const auto resp = ctx.http.Post(req);
	if (!resp.has_value())
		return VerifyResult::JwksFetchFailed;
	if (resp->status_code >= 500)
		return VerifyResult::JwksFetchFailed;
	if (resp->status_code == 404) {
		// 404 = "token not recognised by this OAuth App". This is a
		// genuine token-level rejection (it wasn't issued by this App or
		// has been revoked), so the audit-side reason `invalid_signature`
		// is the right answer for the operator.
		return VerifyResult::InvalidSignature;
	}
	if (resp->status_code != 200) {
		// 401 / 403 = the App's own credentials (introspect_client_id /
		// introspect_client_secret) were rejected by GitHub. That's an
		// operator configuration bug, NOT a token-level issue -- so we
		// report it the same way ValidateTokenViaIntrospection reports a
		// failed introspection call (validator.cpp ~L174): the validator
		// couldn't determine the token's validity, so it returns
		// JwksFetchFailed and the audit reason becomes
		// `jwks_fetch_failed`. That guides operators toward checking
		// their App credentials rather than chasing tampered-token red
		// herrings.
		return VerifyResult::JwksFetchFailed;
	}

	const auto principal = ParseGithubCheckResponse(resp->body);
	if (!principal.has_value())
		return VerifyResult::Malformed;
	ctx.decision_cache.Store(key, *principal, opts.Now());
	if (out_principal != nullptr)
		*out_principal = *principal;
	return VerifyResult::Ok;
}

} // namespace quack_oauth
