#define DUCKDB_EXTENSION_MAIN

#include "quack_oauth_extension.hpp"
#include "quack_oauth_banner.hpp"
#include "check_authorization_function.hpp"
#include "diagnose.hpp"
#include "inspect_sql_function.hpp"
#include "secrets.hpp"
#include "settings.hpp"

// Network-touching scalars are skipped on wasm32 -- duckdb_httplib_openssl
// is not available there. See S-14 in docs/IMPLEMENTATION.md.
#ifndef __EMSCRIPTEN__
#include "acquire_function.hpp"
#include "authorize_sql_function.hpp"
#include "check_token_function.hpp"
#include "device_login_function.hpp"
#include "login_function.hpp"
#include "logout_function.hpp"
#include "refresh_function.hpp"
#include "telemetry_duckdb.hpp"
#endif
#if defined(QUACK_OAUTH_SERVER_CALLBACK) && !defined(__EMSCRIPTEN__)
#include "server_callback.hpp"
#endif

#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

// The build stamps EXT_VERSION_QUACK_OAUTH from the git tag; the fallback keeps
// the banner honest in local builds that do not, and matches the version
// SetProduct reports below.
#ifdef EXT_VERSION_QUACK_OAUTH
#define QUACK_OAUTH_BANNER_VERSION EXT_VERSION_QUACK_OAUTH
#else
#define QUACK_OAUTH_BANNER_VERSION "2026.12.25"
#endif

// Deliberately outside namespace duckdb: the banner library is DuckDB-agnostic
// and the guard macro refers to this object from every guarded source file.
const datazoo::BannerInfo QUACK_OAUTH_BANNER {"quack_oauth", QUACK_OAUTH_BANNER_VERSION,
                                              "https://github.com/DataZooDE/quack-oauth"};

namespace duckdb {

static void LoadInternal(ExtensionLoader &loader) {
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
#ifndef __EMSCRIPTEN__
	// Anonymous usage telemetry. Same key, same library, same opt-out paths
	// as ../erpl and ../erpl-web. SetAPIKey must precede CaptureExtensionLoad;
	// settings registration follows so that user-supplied
	// `quack_oauth_telemetry_key` overrides the default via OnTelemetryKey.
	// Before any event: none is sent while enable_external_access is false.
	FollowExternalAccess(loader.GetDatabaseInstance());
	PostHogTelemetry::Instance().SetAPIKey("phc_t3wwRLtpyEmLHYaZCSszG0MqVr74J6wnCrj9D41zk2t");
	PostHogTelemetry::Instance().SetProduct("quack_oauth", "2026.12.25", "oss");
	PostHogTelemetry::Instance().AssociateGroup("deployment", PostHogTelemetry::GetDistinctId());
	PostHogTelemetry::Instance().CaptureExtensionLoad("quack_oauth", QuackOauthExtension().Version());
#endif
	RegisterQuackOauthSettings(config);
	RegisterQuackOauthSecrets(loader);
	RegisterQuackOauthDiagnose(loader);
	RegisterQuackOauthInspectSql(loader);
	RegisterQuackOauthCheckAuthorization(loader);
#ifndef __EMSCRIPTEN__
	RegisterQuackOauthCheckToken(loader);
	RegisterQuackOauthAuthorizeSql(loader);
	RegisterQuackOauthLogin(loader);
	RegisterQuackOauthLogout(loader);
	RegisterQuackOauthRefresh(loader);
	RegisterQuackOauthDeviceLogin(loader);
	RegisterQuackOauthAcquire(loader);
#endif
#if defined(QUACK_OAUTH_SERVER_CALLBACK) && !defined(__EMSCRIPTEN__)
	RegisterQuackOauthServerCallbacks(loader);
#endif

	datazoo::RegisterBannerOption(loader);
	// Last, so a load that fails earlier never advertises itself. Silent unless
	// stderr is a terminal and the ~/.duckdb stamp is over a day old.
	datazoo::ShowBanner(QUACK_OAUTH_BANNER);
}

void QuackOauthExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}

string QuackOauthExtension::Name() {
	return "quack_oauth";
}

string QuackOauthExtension::Version() const {
#ifdef EXT_VERSION_QUACK_OAUTH
	return EXT_VERSION_QUACK_OAUTH;
#else
	return "";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(quack_oauth, loader) {
	duckdb::LoadInternal(loader);
}
}
