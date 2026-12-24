// Trust policy for JWKS key caching and validation:
// 1. TLS-fetched JWKS material is authoritative and synchronizes cached keys per kid (F1).
// 2. Multi-key verification supports overlapping keys during IdP rotation (F1).
// 3. A (kid, alg) pair with a usable candidate in the fetched JWKS is never negative-cached (F3, F4).
// 4. Outbound JWKS HTTP fetches are rate-limited per kid and bounded globally across all paths (F2, F3, F7).
// 5. A cached key is confirmed by the provider after an hour of use and not trusted after a day without that.

#include "validator.hpp"

#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include "decision_cache.hpp"
#include "introspect.hpp"
#include "jwks_parse.hpp"
#include "jwt_parse.hpp"
#include "tokeninfo.hpp"

namespace quack_oauth {

static bool StartsWith(const std::string &s, const std::string &prefix) {
	return s.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), s.begin());
}

static bool IsForbiddenAlgorithm(const std::string &alg) {
	return alg.empty() || alg == "none" || StartsWith(alg, "HS");
}

static bool AudienceMatches(const std::vector<std::string> &actual, const std::string &expected) {
	if (expected.empty()) {
		return true;
	}
	return std::find(actual.begin(), actual.end(), expected) != actual.end();
}

static bool SignatureMatchesCandidate(VerifyResult res) noexcept {
	return res == VerifyResult::Ok || res == VerifyResult::Expired || res == VerifyResult::NoExpiry ||
	       res == VerifyResult::NotYetValid || res == VerifyResult::WrongIssuer || res == VerifyResult::WrongAudience;
}

// Whether a token that ends at `exp` (0: it names no end) has ended by now, after the requests.
static bool HasEnded(std::int64_t exp, const VerifyOptions &opts) {
	return exp != 0 && opts.Now() - std::clamp<std::int64_t>(opts.clock_skew_s, 0, 3600) > exp;
}

static bool JwkMatchesTokenHeader(const Jwk &k, const std::string &token_alg) noexcept {
	if (!k.use.empty() && k.use != "sig") {
		return false;
	}
	if (!k.alg.empty() && k.alg != token_alg) {
		return false;
	}
	return true;
}

static bool IsCachedKeyUnusable(VerifyResult res) noexcept {
	return res == VerifyResult::InvalidSignature || res == VerifyResult::UnusableKey;
}

static VerifyResult VerifyWithCachedKeys(std::string_view token, const std::vector<Jwk> &keys,
                                         const VerifyOptions &opts) {
	if (keys.empty()) {
		return VerifyResult::UnknownKid;
	}
	bool all_unsupported = true;
	bool saw_invalid_sig = false;
	VerifyResult fallback_failure = VerifyResult::InvalidSignature;
	for (const auto &k : keys) {
		const auto res = VerifyJwt(token, k, opts);
		if (SignatureMatchesCandidate(res)) {
			return res;
		}
		if (res == VerifyResult::InvalidSignature) {
			saw_invalid_sig = true;
		} else if (res != VerifyResult::UnsupportedKeyType) {
			all_unsupported = false;
			fallback_failure = res;
		}
	}
	if (saw_invalid_sig) {
		return VerifyResult::InvalidSignature;
	}
	if (all_unsupported) {
		return VerifyResult::UnsupportedKeyType;
	}
	return fallback_failure;
}

static std::vector<Jwk> MatchingKeys(const std::vector<Jwk> &keys, const std::string &alg) {
	std::vector<Jwk> matching;
	for (const auto &k : keys) {
		if (JwkMatchesTokenHeader(k, alg)) {
			matching.push_back(k);
		}
	}
	return matching;
}

static VerifyResult VerifyAgainstCachedKid(std::string_view token, const std::string &alg,
                                           const std::vector<Jwk> &cached_keys, const VerifyOptions &opts) {
	const auto matching = MatchingKeys(cached_keys, alg);
	if (matching.empty()) {
		return VerifyResult::NoMatchingKey;
	}
	return VerifyWithCachedKeys(token, matching, opts);
}

static std::unordered_map<std::string, std::vector<Jwk>> GroupSigningKeysByKid(const std::vector<Jwk> &keys) {
	std::unordered_map<std::string, std::vector<Jwk>> keys_by_kid;
	for (const auto &k : keys) {
		if (k.use.empty() || k.use == "sig") {
			keys_by_kid[k.kid].push_back(k);
		}
	}
	return keys_by_kid;
}

static std::vector<Jwk> ScreenUsableKeys(const std::vector<Jwk> &raw_keys) {
	std::vector<Jwk> valid;
	for (const auto &cand : raw_keys) {
		if (IsUsableSigningKey(cand)) {
			bool duplicate = false;
			for (const auto &existing : valid) {
				if (SameKeyMaterial(existing, cand)) {
					duplicate = true;
					break;
				}
			}
			if (!duplicate) {
				valid.push_back(cand);
			}
		}
	}
	return valid;
}

static std::optional<VerifyResult> SelectAndVerify(std::string_view token, const std::string &token_alg,
                                                   const std::vector<Jwk> &candidates, const VerifyOptions &opts) {
	for (const auto &cand : candidates) {
		if (JwkMatchesTokenHeader(cand, token_alg)) {
			const auto res = VerifyJwt(token, cand, opts);
			if (SignatureMatchesCandidate(res)) {
				return res;
			}
		}
	}
	return std::nullopt;
}

static bool CommitAndAudit(const std::string &kid, uint64_t reservation_id, const std::vector<Jwk> &candidates,
                           const std::vector<Jwk> &cached_keys, int64_t now_s, ValidateContext &ctx,
                           RefreshEvent *out_refresh) {
	bool has_new_material = false;
	for (const auto &cand : candidates) {
		bool matches_existing = false;
		for (const auto &cached : cached_keys) {
			if (SameKeyMaterial(cand, cached)) {
				matches_existing = true;
				break;
			}
		}
		if (!matches_existing) {
			has_new_material = true;
			break;
		}
	}
	bool has_removed_material = false;
	for (const auto &cached : cached_keys) {
		bool matches_candidate = false;
		for (const auto &cand : candidates) {
			if (SameKeyMaterial(cand, cached)) {
				matches_candidate = true;
				break;
			}
		}
		if (!matches_candidate) {
			has_removed_material = true;
			break;
		}
	}

	const bool committed = ctx.jwks_cache.CommitRefresh(kid, reservation_id, candidates, now_s, ctx.jwks_uri);
	if (out_refresh) {
		out_refresh->kid = kid;
		if (committed) {
			if (has_new_material) {
				out_refresh->SetReason(RefreshReason::Rotated);
			} else if (has_removed_material) {
				out_refresh->SetReason(RefreshReason::Revoked);
			} else {
				out_refresh->SetReason(RefreshReason::NoRotation);
			}
		} else {
			out_refresh->SetReason(RefreshReason::Superseded);
		}
	}
	return committed;
}

// Design note: Sibling key ingestion is intentionally additive for existing cached kids:
// OnPassiveFetchSuccess unions freshly observed key material into existing entries without
// resetting their active reservation or changing fetched_at_s (the keys seen again are confirmed). If total keys exceed
// capacity (kMaxKeysPerKid = 4), oldest cached keys are trimmed to preserve fresh material while keeping active
// unrotated keys undisturbed.
static void IngestSiblingKeys(const std::unordered_map<std::string, std::vector<Jwk>> &keys_by_kid,
                              const std::string &target_kid, int64_t now_s, ValidateContext &ctx) {
	std::unordered_set<std::string> present_kids;
	for (const auto &[s_kid, s_keys] : keys_by_kid) {
		if (!s_kid.empty()) {
			present_kids.insert(s_kid);
		}
	}
	ctx.jwks_cache.ReconcileAbsentKids(present_kids, now_s, ctx.jwks_uri, target_kid);

	for (const auto &[s_kid, s_keys] : keys_by_kid) {
		if (s_kid != target_kid) {
			const auto usable = ScreenUsableKeys(s_keys);
			if (!usable.empty()) {
				ctx.jwks_cache.OnPassiveFetchSuccess(s_kid, usable, now_s, ctx.jwks_uri);
			}
		}
	}
}

static std::optional<std::vector<Jwk>> FetchAndParseJwks(const std::string &kid, const VerifyOptions &opts,
                                                         ValidateContext &ctx, RefreshEvent *out_refresh) {
	ctx.jwks_cache.RecordJwksFetch(opts.now_s);

	const auto refresh = ctx.http.Get(ctx.jwks_uri);
	if (!refresh.has_value() || refresh->status_code != 200) {
		if (out_refresh) {
			out_refresh->kid = kid;
			out_refresh->SetReason(RefreshReason::FetchFailed);
		}
		return std::nullopt;
	}

	const auto keys = ParseJwksJson(refresh->body);
	if (keys.empty()) {
		if (out_refresh) {
			out_refresh->kid = kid;
			out_refresh->SetReason(RefreshReason::ParseFailed);
		}
		return std::nullopt;
	}
	return keys;
}

static void PrioritizeMatchingKey(std::vector<Jwk> &candidates, std::string_view token, const std::string &token_alg,
                                  const VerifyOptions &opts, std::optional<VerifyResult> &out_verified) {
	if (candidates.size() <= 1) {
		return;
	}
	for (std::size_t i = 0; i < candidates.size(); ++i) {
		std::vector<Jwk> single = {candidates[i]};
		const auto res = SelectAndVerify(token, token_alg, single, opts);
		if (res.has_value() && SignatureMatchesCandidate(*res)) {
			if (i > 0) {
				std::swap(candidates[0], candidates[i]);
			}
			out_verified = res;
			break;
		}
	}
}

static void PrioritizeNewKeys(std::vector<Jwk> &candidates, const std::vector<Jwk> &existing_keys) {
	if (candidates.size() <= kMaxKeysPerKid || existing_keys.empty()) {
		return;
	}

	std::vector<Jwk> reordered;
	reordered.reserve(candidates.size());
	for (const auto &k : candidates) {
		bool is_old = false;
		for (const auto &old_k : existing_keys) {
			if (SameKeyMaterial(k, old_k)) {
				is_old = true;
				break;
			}
		}
		if (!is_old) {
			reordered.push_back(k);
		}
	}
	for (const auto &k : candidates) {
		bool is_old = false;
		for (const auto &old_k : existing_keys) {
			if (SameKeyMaterial(k, old_k)) {
				is_old = true;
				break;
			}
		}
		if (is_old) {
			reordered.push_back(k);
		}
	}
	candidates = std::move(reordered);
}

static void CommitTargetKid(const std::string &kid, std::uint64_t reservation_id, std::string_view token,
                            const std::string &token_alg,
                            const std::unordered_map<std::string, std::vector<Jwk>> &keys_by_kid,
                            const VerifyOptions &opts, ValidateContext &ctx, RefreshEvent *out_refresh,
                            std::optional<VerifyResult> &out_verified) {
	const auto cand_it = keys_by_kid.find(kid);
	if (cand_it == keys_by_kid.end()) {
		if (out_refresh) {
			out_refresh->kid = kid;
			const bool evicted = ctx.jwks_cache.RecordKidAbsent(kid, reservation_id, opts.now_s, ctx.jwks_uri);
			out_refresh->SetReason(evicted ? RefreshReason::KidEvicted : RefreshReason::KidAbsent);
		}
		return;
	}

	auto candidates = ScreenUsableKeys(cand_it->second);
	if (candidates.empty()) {
		if (out_refresh) {
			out_refresh->kid = kid;
			out_refresh->SetReason(RefreshReason::ParseFailed);
		}
		return;
	}

	PrioritizeMatchingKey(candidates, token, token_alg, opts, out_verified);

	const auto live_lookup = ctx.jwks_cache.Lookup(kid, opts.now_s, ctx.jwks_uri);
	if (!out_verified.has_value()) {
		PrioritizeNewKeys(candidates, live_lookup.keys);
	}
	const bool committed =
	    CommitAndAudit(kid, reservation_id, candidates, live_lookup.keys, opts.now_s, ctx, out_refresh);
	if (!committed) {
		out_verified.reset();
	}
}

static std::optional<VerifyResult> ReverifyAfterCommit(std::string_view token, const std::string &kid,
                                                       const std::string &token_alg, const VerifyOptions &opts,
                                                       ValidateContext &ctx,
                                                       const std::optional<VerifyResult> &cached_verified) {
	if (cached_verified.has_value()) {
		return *cached_verified;
	}
	const auto recheck = ctx.jwks_cache.Lookup(kid, opts.now_s, ctx.jwks_uri);
	if (recheck.status == JwksLookupStatus::Hit && !recheck.keys.empty()) {
		const auto matching = MatchingKeys(recheck.keys, token_alg);
		if (matching.empty()) {
			return VerifyResult::NoMatchingKey;
		}
		const auto verified_result = SelectAndVerify(token, token_alg, matching, opts);
		if (verified_result.has_value()) {
			return *verified_result;
		}
	}
	return VerifyResult::InvalidSignature;
}

static std::optional<VerifyResult> TryRefreshRotatedKid(std::string_view token, const std::string &kid,
                                                        const std::string &token_alg, const VerifyOptions &opts,
                                                        ValidateContext &ctx, RefreshEvent *out_refresh) {
	RefreshEvent local_refresh;
	RefreshEvent *effective_refresh = out_refresh ? out_refresh : &local_refresh;

	if (!ctx.jwks_cache.CanFetchJwks(opts.now_s)) {
		ctx.jwks_cache.IncrementThrottledRefreshes(/*is_budget=*/true, opts.now_s);
		effective_refresh->kid = kid;
		effective_refresh->SetReason(RefreshReason::BudgetThrottled);
		ctx.jwks_cache.SetLastRefreshReason(ToString(RefreshReason::BudgetThrottled));
		return std::nullopt;
	}

	const auto reservation_id = ctx.jwks_cache.TryReserveRefresh(kid, opts.now_s, ctx.jwks_uri);
	if (reservation_id == 0) {
		ctx.jwks_cache.IncrementThrottledRefreshes(/*is_budget=*/false, opts.now_s);
		effective_refresh->kid = kid;
		effective_refresh->SetReason(RefreshReason::Throttled);
		ctx.jwks_cache.SetLastRefreshReason(ToString(RefreshReason::Throttled));
		return std::nullopt;
	}

	const auto keys = FetchAndParseJwks(kid, opts, ctx, effective_refresh);
	if (!keys.has_value()) {
		ctx.jwks_cache.SetLastRefreshReason(ToString(effective_refresh->reason_enum));
		return std::nullopt;
	}

	const auto keys_by_kid = GroupSigningKeysByKid(*keys);
	std::optional<VerifyResult> verified_candidate;
	CommitTargetKid(kid, reservation_id, token, token_alg, keys_by_kid, opts, ctx, effective_refresh,
	                verified_candidate);
	IngestSiblingKeys(keys_by_kid, kid, opts.now_s, ctx);
	ctx.jwks_cache.RecordJwksFetchSuccess(opts.Now(), ctx.jwks_uri); // as fresh as the answer, not as the request

	ctx.jwks_cache.SetLastRefreshReason(ToString(effective_refresh->reason_enum));
	return ReverifyAfterCommit(token, kid, token_alg, opts, ctx, verified_candidate);
}

std::size_t IngestJwksDocument(JwksCache &cache, std::string_view body, std::int64_t now_s,
                               const std::string &jwks_uri, std::string &error) {
	const auto keys = ParseJwksJson(body);
	if (keys.empty()) {
		error = "has no keys: it is not a JWKS document";
		return 0;
	}
	std::size_t stored = 0;
	for (const auto &[kid, kid_keys] : GroupSigningKeysByKid(keys)) {
		if (kid.empty()) {
			continue; // a token always names its key: a kid-less key is never looked up
		}
		const auto usable = ScreenUsableKeys(kid_keys);
		if (usable.empty()) {
			continue;
		}
		cache.OnPassiveFetchSuccess(kid, usable, now_s, jwks_uri);
		stored++;
	}
	if (stored == 0) {
		error = "holds no usable signing key";
		return 0;
	}
	cache.RecordJwksFetch(now_s);
	cache.RecordJwksFetchSuccess(now_s, jwks_uri);
	error.clear();
	return stored;
}

// The keys may have changed or ended while the refresh was on its way: `before`, and what it said about the token,
// count only if they are still there.
static VerifyResult VerifyAfterFailedRefresh(std::string_view token, const JwtParsed &parsed,
                                             const std::vector<Jwk> &before, VerifyResult said,
                                             const VerifyOptions &opts, ValidateContext &ctx) {
	const auto lookup = ctx.jwks_cache.Lookup(parsed.kid, opts.Now(), ctx.jwks_uri);
	if (lookup.status != JwksLookupStatus::Hit) {
		return VerifyResult::JwksFetchFailed;
	}
	const auto matching = MatchingKeys(lookup.keys, parsed.alg);
	if (SameKeyMaterial(matching, before)) {
		return said;
	}
	return matching.empty() ? VerifyResult::NoMatchingKey : VerifyWithCachedKeys(token, matching, opts);
}

// Whether a request may follow. If not, `out` says what counts instead. A client that refuses throws when it is asked,
// before any throttle has noted the request.
static bool MayFetch(ValidateContext &ctx, VerifyResult &out) {
	switch (ctx.http.ReadyFor(ctx.jwks_uri)) {
	case IHttpClient::Ready::RUNNING:
		out = VerifyResult::JwksFetchRunning;
		return false;
	case IHttpClient::Ready::REFUSED:
		ctx.http.Get(ctx.jwks_uri);
		out = VerifyResult::JwksFetchFailed;
		return false;
	case IHttpClient::Ready::YES:
		break;
	}
	return true;
}

static VerifyResult ValidateParsedToken(std::string_view token, const std::optional<JwtParsed> &parsed,
                                        const VerifyOptions &opts, ValidateContext &ctx, RefreshEvent *out_refresh) {
	if (IsForbiddenAlgorithm(parsed->alg) || !IsAlgorithmAllowed(parsed->alg, opts.allowed_algorithms)) {
		return VerifyResult::DisallowedAlgorithm;
	}

	if (parsed->kid.empty()) {
		return VerifyResult::UnknownKid;
	}

	const auto first_lookup = ctx.jwks_cache.Lookup(parsed->kid, opts.now_s, ctx.jwks_uri);
	if (first_lookup.status == JwksLookupStatus::Hit) {
		const auto matching = MatchingKeys(first_lookup.keys, parsed->alg);
		const auto cached_result =
		    matching.empty() ? VerifyResult::NoMatchingKey : VerifyWithCachedKeys(token, matching, opts);
		if (!matching.empty() && !IsCachedKeyUnusable(cached_result) &&
		    (!ctx.jwks_cache.RefreshDue(parsed->kid, opts.now_s, ctx.jwks_uri) ||
		     ctx.http.ReadyFor(ctx.jwks_uri) != IHttpClient::Ready::YES)) {
			return cached_result;
		}
		// The key did not fit, or it is time to ask whether the provider still publishes it.
		VerifyResult instead;
		if (!MayFetch(ctx, instead)) {
			return instead;
		}
		if (const auto refreshed = TryRefreshRotatedKid(token, parsed->kid, parsed->alg, opts, ctx, out_refresh)) {
			return *refreshed;
		}
		return VerifyAfterFailedRefresh(token, *parsed, matching, cached_result, opts, ctx);
	}
	if (first_lookup.status == JwksLookupStatus::RateLimited) {
		ctx.jwks_cache.IncrementThrottledRefreshes(/*is_budget=*/false, opts.now_s);
		if (out_refresh) {
			out_refresh->kid = parsed->kid;
			out_refresh->SetReason(RefreshReason::Throttled);
		}
		return VerifyResult::JwksThrottled;
	}

	if (ctx.jwks_cache.HasFreshJwksDocument(opts.now_s, kGlobalFetchBudgetWindowSeconds, ctx.jwks_uri)) {
		return VerifyResult::UnknownKid;
	}

	VerifyResult instead;
	if (!MayFetch(ctx, instead)) {
		return instead;
	}

	if (!ctx.jwks_cache.CanFetchJwks(opts.now_s)) {
		ctx.jwks_cache.IncrementThrottledRefreshes(/*is_budget=*/true, opts.now_s);
		if (out_refresh) {
			out_refresh->kid = parsed->kid;
			out_refresh->SetReason(RefreshReason::BudgetThrottled);
		}
		return VerifyResult::JwksThrottled;
	}

	ctx.jwks_cache.RecordJwksFetch(opts.now_s);
	const auto resp = ctx.http.Get(ctx.jwks_uri);
	if (!resp.has_value() || resp->status_code != 200) {
		return VerifyResult::JwksFetchFailed;
	}

	const auto keys = ParseJwksJson(resp->body);
	if (keys.empty()) {
		ctx.jwks_cache.OnFetchMiss(parsed->kid, opts.now_s, ctx.jwks_uri);
		return VerifyResult::UnknownKid;
	}

	const auto keys_by_kid = GroupSigningKeysByKid(keys);

	std::optional<VerifyResult> cold_verified;
	for (const auto &[k_kid, k_keys] : keys_by_kid) {
		auto usable = ScreenUsableKeys(k_keys);
		if (!usable.empty()) {
			if (k_kid == parsed->kid) {
				PrioritizeMatchingKey(usable, token, parsed->alg, opts, cold_verified);
			}
			ctx.jwks_cache.OnPassiveFetchSuccess(k_kid, usable, opts.now_s, ctx.jwks_uri);
		}
	}

	ctx.jwks_cache.RecordJwksFetchSuccess(opts.Now(), ctx.jwks_uri); // as fresh as the answer, not as the request

	const auto second_lookup = ctx.jwks_cache.Lookup(parsed->kid, opts.now_s, ctx.jwks_uri);
	if (second_lookup.status != JwksLookupStatus::Hit || second_lookup.keys.empty()) {
		ctx.jwks_cache.OnFetchMiss(parsed->kid, opts.now_s, ctx.jwks_uri);
		const auto cand_it = keys_by_kid.find(parsed->kid);
		if (cand_it != keys_by_kid.end()) {
			bool saw_rsa_too_small = false;
			for (const auto &k : cand_it->second) {
				if (k.kty == "RSA") {
					bool sub_2048 = false;
					JwkRsaToPem(k, sub_2048);
					if (sub_2048) {
						saw_rsa_too_small = true;
					}
				}
			}
			return saw_rsa_too_small ? VerifyResult::UnsupportedKeyType : VerifyResult::UnusableKey;
		}
		for (const auto &k : keys) {
			if (k.kid == parsed->kid) {
				return VerifyResult::NoMatchingKey;
			}
		}
		return VerifyResult::UnknownKid;
	}

	if (cold_verified.has_value() && SignatureMatchesCandidate(*cold_verified)) {
		return *cold_verified;
	}
	return VerifyAgainstCachedKid(token, parsed->alg, second_lookup.keys, opts);
}

VerifyResult ValidateToken(std::string_view token, const VerifyOptions &opts, ValidateContext &ctx,
                           RefreshEvent *out_refresh) {
	const auto parsed = ParseJwt(token);
	if (!parsed) {
		return VerifyResult::Malformed;
	}
	const auto result = ValidateParsedToken(token, parsed, opts, ctx, out_refresh);
	// The keys may have come over the network, or after a wait for the lock: the token must still be valid now.
	return result == VerifyResult::Ok && HasEnded(parsed->exp, opts) ? VerifyResult::Expired : result;
}

VerifyResult ValidateTokenViaTokeninfo(std::string_view token, const VerifyOptions &opts, TokeninfoContext &ctx,
                                       Principal *out_principal) {
	if (token.empty()) {
		return VerifyResult::Malformed;
	}

	const auto key = DecisionCache::KeyOf({"tokeninfo", ctx.endpoint, "", "", ctx.expected_audience, token});
	if (const auto cached = ctx.decision_cache.Lookup(key, opts.now_s)) {
		if (out_principal != nullptr) {
			*out_principal = *cached;
		}
		return VerifyResult::Ok;
	}

	const auto resp = QueryTokeninfo(ctx.http, ctx.endpoint, token);
	if (!resp.has_value()) {
		// Transport failure / 5xx -- treat as fetch failure.
		return VerifyResult::JwksFetchFailed;
	}
	if (!resp->active) {
		// Google's tokeninfo returns HTTP 400 for invalid/revoked tokens;
		// our QueryTokeninfo surfaces those as active=false.
		return VerifyResult::InvalidSignature;
	}

	// Audience check: for Google service-account tokens, `aud == azp` and
	// both equal the service account's unique numeric id. Accept a match
	// against either.
	if (!ctx.expected_audience.empty()) {
		if (resp->aud != ctx.expected_audience && resp->azp != ctx.expected_audience) {
			return VerifyResult::WrongAudience;
		}
	}

	// Exp check with clock skew.
	if (HasEnded(resp->exp, opts)) {
		return VerifyResult::Expired;
	}

	Principal p;
	p.subject = resp->subject.empty() ? resp->azp : resp->subject;
	if (!resp->scope.empty()) {
		std::size_t start = 0;
		while (start < resp->scope.size()) {
			auto end = resp->scope.find(' ', start);
			if (end == std::string::npos)
				end = resp->scope.size();
			if (end > start) {
				p.scopes.emplace_back(resp->scope.substr(start, end - start));
			}
			start = end + 1;
		}
	}
	p.exp = resp->exp;
	ctx.decision_cache.Store(key, p, opts.Now());
	if (out_principal != nullptr) {
		*out_principal = p;
	}
	return VerifyResult::Ok;
}

VerifyResult ValidateTokenViaIntrospection(std::string_view token, const VerifyOptions &opts, IntrospectContext &ctx,
                                           Principal *out_principal) {
	if (token.empty()) {
		return VerifyResult::Malformed;
	}

	// Decision cache short-circuits the IdP round-trip (R-S-5, R-N-6 hot
	// path target). Keyed on the token and this configuration; TTL was capped at exp on Store.
	const auto key = DecisionCache::KeyOf(
	    {"introspect", ctx.endpoint, ctx.client_id, ctx.expected_issuer, ctx.expected_audience, token});
	if (const auto cached = ctx.decision_cache.Lookup(key, opts.now_s)) {
		if (out_principal != nullptr) {
			*out_principal = *cached;
		}
		return VerifyResult::Ok;
	}

	const auto resp = IntrospectToken(ctx.http, ctx.endpoint, ctx.client_id, ctx.client_secret, token);
	if (!resp.has_value()) {
		// Transport, non-200, malformed -- treat as fetch failure rather
		// than InvalidSignature (we couldn't determine signature validity).
		return VerifyResult::JwksFetchFailed;
	}
	if (!resp->active) {
		// Hard reject per R-S-5. We deliberately don't cache negative
		// decisions: a token may flip active=true→false during its
		// lifetime (revocation) but not the other direction, so caching
		// a no would risk locking out a revoked-then-reissued token. The
		// positive cache is enough for the perf target.
		return VerifyResult::InvalidSignature;
	}

	// iss / aud checks against the introspect response. They're advisory
	// when the IdP doesn't return them.
	if (!ctx.expected_issuer.empty() && !resp->issuer.empty() && resp->issuer != ctx.expected_issuer) {
		return VerifyResult::WrongIssuer;
	}
	if (!ctx.expected_audience.empty() && !resp->audience.empty() &&
	    !AudienceMatches(resp->audience, ctx.expected_audience)) {
		return VerifyResult::WrongAudience;
	}
	// `active` should cover this; an answer that names an end in the past is refused all the same.
	if (HasEnded(resp->exp, opts)) {
		return VerifyResult::Expired;
	}

	Principal p;
	p.subject = resp->subject;
	p.issuer = resp->issuer;
	if (!resp->scope.empty()) {
		// Split space-delimited per RFC 6749 §3.3.
		std::size_t start = 0;
		while (start < resp->scope.size()) {
			auto end = resp->scope.find(' ', start);
			if (end == std::string::npos)
				end = resp->scope.size();
			if (end > start) {
				p.scopes.emplace_back(resp->scope.substr(start, end - start));
			}
			start = end + 1;
		}
	}
	for (const auto &s : resp->scp) {
		p.scopes.push_back(s);
	}
	p.exp = resp->exp;

	ctx.decision_cache.Store(key, p, opts.Now());
	if (out_principal != nullptr) {
		*out_principal = p;
	}
	return VerifyResult::Ok;
}

} // namespace quack_oauth
