#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "jwks_cache.hpp"

namespace quack_oauth {

// Outcome of `VerifyJwt`. A single enum value is enough for the caller to
// produce a stable diagnostic reason code per architecture section 8.3 error
// taxonomy (`invalid_signature`, `expired`, `wrong_audience`, ...).
enum class VerifyResult {
	Ok,
	Malformed,
	DisallowedAlgorithm,
	InvalidSignature,
	Expired,
	NoExpiry, // signature and claims are good, but the token has no `exp`
	NotYetValid,
	WrongIssuer,
	WrongAudience,
	UnsupportedKeyType,
	UnusableKey,
	NoMatchingKey,
	// Reported by the validator orchestration (slice S-7b.1); never produced
	// by the standalone `VerifyJwt` call.
	UnknownKid,
	JwksFetchFailed,
	JwksThrottled,
	JwksFetchRunning, // for somebody else: wait for it and ask again. Only from a client that says so (ReadyFor)
};

struct VerifyOptions {
	// When set, the token's `iss` claim MUST equal this exactly.
	std::string expected_issuer;
	// When set, the token's `aud` set MUST contain this value.
	std::string expected_audience;
	// Per R-S-3, default 60 s.
	std::int64_t clock_skew_s = 60;
	// Caller-provided wall clock in unix seconds. Required (no implicit
	// `std::chrono::system_clock::now()` -- the verifier must be deterministic
	// under Catch2).
	std::int64_t now_s = 0;
	// Optional: the wall clock itself. A validator that asked the provider reads
	// the time again afterwards, so the answer is judged by when it arrived.
	std::function<std::int64_t()> clock;
	std::int64_t Now() const {
		return clock ? clock() : now_s;
	}
	// Allowed `alg` values. Empty means use the architecture default
	// {RS256, RS384, RS512, ES256, ES384, EdDSA}. `none` and HS* are rejected unconditionally per
	// R-S-3 regardless of this list.
	std::vector<std::string> allowed_algorithms;
};

// Architecture default allowed algorithms {RS256, RS384, RS512, ES256, ES384, EdDSA}.
const std::vector<std::string> &DefaultAllowedAlgorithms() noexcept;

// Check whether `alg` is allowed under `whitelist`. If `whitelist` is empty,
// uses DefaultAllowedAlgorithms().
bool IsAlgorithmAllowed(const std::string &alg, const std::vector<std::string> &whitelist) noexcept;

// Verify a compact-serialized JWT against a JWK, applying R-S-3 algorithm
// allowlisting, claim checks (`iss`, `aud`), and time checks (`exp`, `nbf`)
// with caller-injected `now_s`. A token without `exp` is refused (NoExpiry).
//
// Pure logic: no I/O, no globals, no `std::chrono::system_clock::now()`.
// Supports the algorithms in R-S-3:
//   - RSA (kty=RSA): RS256 / RS384 / RS512
//   - EC  (kty=EC):  ES256 (P-256) / ES384 (P-384)
//   - OKP (kty=OKP): EdDSA (Ed25519)
VerifyResult VerifyJwt(std::string_view token, const Jwk &jwk, const VerifyOptions &opts);

// Convert an RSA JWK (`n`, `e` base64url-encoded) to a PEM-encoded
// SubjectPublicKeyInfo. Returns `std::nullopt` if `n` or `e` is empty,
// not valid base64url, or modulus < 512 bits. The 2-argument overload sets
// `out_sub_2048 = true` only when the key parsed successfully but has modulus
// between 512 and 2047 bits.
std::optional<std::string> JwkRsaToPem(const Jwk &jwk);
std::optional<std::string> JwkRsaToPem(const Jwk &jwk, bool &out_sub_2048);

// Determines whether a JWK has valid key material and meets minimum security
// requirements for signing verification (e.g. RSA >= 2048 bits, valid EC/OKP curve).
bool IsUsableSigningKey(const Jwk &jwk);

// Convert an EC JWK (`crv` ∈ {P-256, P-384}, `x`, `y` base64url-encoded) to
// a PEM-encoded SubjectPublicKeyInfo. Returns nullopt for unsupported
// curves or malformed fields.
std::optional<std::string> JwkEcToPem(const Jwk &jwk);

// Convert an OKP JWK (`crv == "Ed25519"`, `x` base64url-encoded) to a PEM-
// encoded SubjectPublicKeyInfo. Returns nullopt for unsupported curves or
// malformed fields.
std::optional<std::string> JwkOkpToPem(const Jwk &jwk);

} // namespace quack_oauth
