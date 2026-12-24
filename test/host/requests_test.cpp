// The requests of server-callback mode: the signing keys, and the host's messages to its own quack. Real hosts on a
// LOADed quack, a provider on loopback. What a client is told, what the operator is told, when the requests stop.
// Test-only.

#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "catch.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <mutex>
#include <random>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "duckdb.hpp"
#include "duckdb/main/config.hpp"

#include "host_fixtures.hpp"
#include "server_callback_internal.hpp"
#include "test_hooks.hpp"

using namespace duckdb;
using namespace quack_oauth_test; // NOLINT
using quack_oauth::GwError;
namespace hooks = quack_oauth::test_hooks;
using Millis = std::chrono::milliseconds;

namespace {

const string kClientText =
    "GW-A015 unavailable: the identity provider's signing keys could not be fetched - Try again in a "
    "minute. If it persists, ask the gateway admin to run `erpl-gateway doctor`.";
const string kAccessText =
    "the signing keys of https://issuer.test cannot be fetched: enable_external_access is false in this database. For "
    "the "
    "author of the host: QuackOauthServerConfig::allow_key_fetch_without_external_access = true, set before "
    "QuackOauthHost::Start, allows the requests to the configured jwks_uri addresses, and nothing else";

void ExternalAccessOff(DuckDB &db) {
	DBConfig::GetConfig(*db.instance).SetOptionByName("enable_external_access", Value::BOOLEAN(false));
}

string Token(const string &subject = "alice", const string &issuer = "https://issuer.test") {
	const auto now = QuackOauthNowS();
	return SignJwt(issuer, subject, "erpl-gateway", now, now + 300);
}

// With the audit records of the host.
struct Audited {
	QuackOauthHostOptions options;
	std::mutex mu;
	vector<QuackOauthAuditRecord> records;

	explicit Audited(const string &jwks_uri) : options(BaseOptions(jwks_uri)) {
		options.identity.clock_skew_s = 0;
		options.identity.audit_sink = [this](const QuackOauthAuditRecord &record) {
			std::lock_guard<std::mutex> guard(mu);
			records.push_back(record);
		};
	}
	string Details(const string &event) {
		std::lock_guard<std::mutex> guard(mu);
		string out;
		for (auto &record : records) {
			out += record.event == event ? record.detail + "\n" : "";
		}
		return out;
	}
};

int64_t Took(const std::function<void()> &run) {
	const auto start = std::chrono::steady_clock::now();
	run();
	return std::chrono::duration_cast<Millis>(std::chrono::steady_clock::now() - start).count();
}

string HttpLog(QuackOauthHost &host) {
	auto rows = host.HostConnection().Query("SELECT message FROM duckdb_logs WHERE type = 'HTTP'");
	REQUIRE_FALSE(rows->HasError());
	string out;
	while (auto chunk = rows->Fetch()) {
		for (idx_t i = 0; i < chunk->size(); i++) {
			out += chunk->GetValue(0, i).ToString() + "\n";
		}
		if (chunk->size() == 0) {
			break;
		}
	}
	return out;
}

int Count(const string &text, const string &part) {
	int count = 0;
	for (size_t at = 0; (at = text.find(part, at)) != string::npos; at += part.size()) {
		count++;
	}
	return count;
}

} // namespace

// --- enable_external_access = false
// ---------------------------------------------------------------------------------------

TEST_CASE("without external access a login that needs keys is refused, and only the host is told why",
          "[host][access]") {
	LoopbackJwksServer jwks;
	auto db = OpenDb();
	Connection(*db).Query("SET allow_persistent_secrets = false");
	Audited audited(jwks.Uri());
	ExternalAccessOff(*db);
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	for (int i = 0; i < 2; i++) { // the second time no throttle may answer instead
		auto verified = host->VerifyBearerToken(Token());
		CHECK_FALSE(verified.ok);
		CHECK(verified.error == GwError::A015);
		CHECK(verified.detail == "token verification failed: " + kAccessText);
		CHECK(verified.principal.principal.empty());

		auto refused = Connect(host->ListenUri(), Token());
		CHECK(refused.Is(quack_oauth::wire::MessageType::ERROR_RESPONSE));
		CHECK(refused.error.find(kClientText) != string::npos);
		CHECK(refused.error.find("external") == string::npos);
		CHECK(refused.error.find("127.0.0.1") == string::npos);
	}
	CHECK(Count(audited.Details("authn_denied"), kAccessText) == 2);
	auto prefetched = host->PrefetchJwks(Millis(5000));
	REQUIRE(prefetched.size() == 1);
	CHECK_FALSE(prefetched[0].ok);
	CHECK(prefetched[0].error == kAccessText);
	CHECK(jwks.hits == 0);
	CHECK(host->Sessions().empty());
}

TEST_CASE("the host's option allows the requests for keys, and is no setting", "[host][access]") {
	CHECK_FALSE(QuackOauthServerConfig().allow_key_fetch_without_external_access);
	LoopbackJwksServer jwks;
	auto db = OpenDb();
	Connection(*db).Query("SET allow_persistent_secrets = false");
	Audited audited(jwks.Uri());
	audited.options.identity.allow_key_fetch_without_external_access = true;
	ExternalAccessOff(*db);
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	CHECK(Connect(host->ListenUri(), Token()).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
	CHECK(jwks.hits == 1);
	auto settings = host->HostConnection().Query(
	    "SELECT count(*) FROM duckdb_settings() WHERE name LIKE '%key_fetch%' OR name LIKE 'quack_oauth%external%'");
	CHECK(settings->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
}

TEST_CASE("cached keys go on without external access and without a request", "[host][access]") {
	LoopbackJwksServer jwks;
	auto db = OpenDb();
	Audited audited(jwks.Uri());
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	REQUIRE(host->PrefetchJwks(Millis(5000))[0].ok);
	ExternalAccessOff(*db);
	CHECK(host->VerifyBearerToken(Token()).ok);
	CHECK(Connect(host->ListenUri(), Token()).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
	CHECK(jwks.hits == 1);
}

// --- Fetching keys
// --------------------------------------------------------------------------------------------------------

TEST_CASE("a fetch that fails lets nobody in, and the host is told the reason", "[host][keys]") {
	struct Case {
		const char *reason;
		LoopbackJwksServer::Answer answer;
	};
	const auto keys = TestRsaKey().jwks_json;
	const vector<Case> cases = {
	    {"answered HTTP 500",
		 [&](LoopbackJwksServer &, host_http::Response &r) {
		     r.status = 500;
		     r.body = keys;
	     }},
	    {"answered HTTP 404",
		 [&](LoopbackJwksServer &, host_http::Response &r) {
		     r.status = 404;
		     r.body = keys;
	     }},
	    {"answered HTTP 302",
		 [](LoopbackJwksServer &site, host_http::Response &r) {
		     if (site.hits == 1) {
			     r.set_redirect(site.Uri());
		     } else {
			     LoopbackJwksServer::Good(site, r);
		     }
	     }},
	    {"larger than", [&](LoopbackJwksServer &, host_http::Response &r) { r.body = keys + string(2 << 20, ' '); }},
	    {"127.0.0.1",
		 [&](LoopbackJwksServer &, host_http::Response &r) { // cut short
		     r.set_content_provider(keys.size() + 9, "application/json",
			                        [&](size_t, size_t, host_http::DataSink &sink) {
			                            sink.write(keys.data(), keys.size());
			                            return false;
		                            });
	     }},
	    {"no answer in time", LoopbackJwksServer::Silent},
	};
	for (auto &c : cases) {
		LoopbackJwksServer jwks(c.answer);
		auto db = OpenDb();
		Audited audited(jwks.Uri());
		audited.options.identity.jwks_wait_ms = 1000;
		auto host = QuackOauthHost::Start(*db->instance, audited.options);
		INFO(c.reason);
		auto verified = host->VerifyBearerToken(Token());
		CHECK_FALSE(verified.ok);
		CHECK(verified.error == GwError::A015);
		INFO(verified.detail);
		CHECK(verified.detail.find("token verification failed: the JWKS endpoint " + jwks.Uri()) == 0);
		CHECK(verified.detail.find(c.reason) != string::npos);
		auto refused = Connect(host->ListenUri(), Token());
		CHECK(refused.error.find(kClientText) != string::npos);
		CHECK(host->Sessions().empty());
	}
}

TEST_CASE("Retry-After is obeyed if the connect has the time", "[host][keys]") {
	auto busy = [](const char *seconds) {
		return [seconds](LoopbackJwksServer &site, host_http::Response &response) {
			if (site.hits == 1) {
				response.status = 429;
				response.set_header("Retry-After", seconds);
			} else {
				LoopbackJwksServer::Good(site, response);
			}
		};
	};
	{
		LoopbackJwksServer jwks(busy("1"));
		auto db = OpenDb();
		auto host = QuackOauthHost::Start(*db->instance, Audited(jwks.Uri()).options);
		QuackOauthVerifyOutcome verified;
		CHECK(Took([&] { verified = host->VerifyBearerToken(Token()); }) >= 1000);
		CHECK(verified.ok);
		CHECK(jwks.hits == 2);
	}
	{
		LoopbackJwksServer jwks(busy("60"));
		auto db = OpenDb();
		auto host = QuackOauthHost::Start(*db->instance, Audited(jwks.Uri()).options);
		QuackOauthVerifyOutcome verified;
		CHECK(Took([&] { verified = host->VerifyBearerToken(Token()); }) < 1000);
		CHECK(verified.error == GwError::A015);
		CHECK(verified.detail.find("answered HTTP 429") != string::npos);
		CHECK(jwks.hits == 1);
	}
}

TEST_CASE("who waits for a fetch of another session ends with its own deadline", "[host][keys]") {
	LoopbackJwksServer jwks(LoopbackJwksServer::Silent);
	auto db = OpenDb();
	Audited audited(jwks.Uri());
	audited.options.identity.jwks_wait_ms = 800;
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	auto prefetch = std::async(std::launch::async, [&] { return host->PrefetchJwks(Millis(3000)); });
	jwks.WaitForHits(1);
	QuackOauthVerifyOutcome verified;
	const auto took = Took([&] { verified = host->VerifyBearerToken(Token()); });
	CHECK(took >= 750);
	CHECK(took < 1600);
	CHECK(verified.error == GwError::A015);
	CHECK(verified.detail == "token verification failed: another request for the signing keys was still running");
	CHECK(jwks.hits == 1);
	CHECK(prefetch.wait_for(Millis(0)) == std::future_status::timeout);
	CHECK_FALSE(prefetch.get()[0].ok);
}

TEST_CASE("Stop ends a running fetch, and nothing is left of the database", "[host][keys][stop]") {
	LoopbackJwksServer jwks(LoopbackJwksServer::Silent);
	auto db = OpenDb();
	weak_ptr<DatabaseInstance> instance = db->instance;
	Audited audited(jwks.Uri());
	audited.options.identity.jwks_wait_ms = 30000;
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	const auto uri = host->ListenUri();
	std::atomic<bool> let_in {false};
	std::thread client([&] { // through quack: its thread runs the fetch
		auto hp = ParseHostPort(uri);
		host_http::Client http(hp.first, hp.second);
		http.set_read_timeout(20, 0);
		auto body = quack_oauth::wire::EncodeConnectionRequest(Token(), DuckDB::LibraryVersion(), DuckDB::Platform(),
		                                                       "test-client", 60);
		auto answer = http.Post("/quack", body.data(), body.size(), "application/vnd.duckdb");
		if (answer && answer->status == 200) {
			let_in =
			    quack_oauth::wire::DecodeResponse(answer->body).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE);
		}
	});
	jwks.WaitForHits(1);
	auto waiting = std::async(std::launch::async, [&] { return host->VerifyBearerToken(Token("bob")); });
	std::this_thread::sleep_for(Millis(100));
	CHECK(Took([&] { host->Stop(); }) < 2000);
	CHECK(waiting.wait_for(Millis(1000)) == std::future_status::ready);
	CHECK_FALSE(waiting.get().ok);
	const auto hits = jwks.hits.load();
	host.reset();
	db.reset();
	client.join();
	CHECK_FALSE(let_in);
	for (int i = 0; i < 300 && !instance.expired(); i++) {
		std::this_thread::sleep_for(Millis(10));
	}
	CHECK(instance.expired());
	CHECK(jwks.hits == hits);
}

TEST_CASE("a fetch for one session holds up no other work of the host", "[host][keys]") {
	LoopbackJwksServer good;
	LoopbackJwksServer silent(LoopbackJwksServer::Silent);
	auto db = OpenDb();
	Audited audited(good.Uri());
	audited.options.identity.issuers.push_back({"https://silent.test", "erpl-gateway", silent.Uri()});
	audited.options.identity.jwks_wait_ms = 3000;
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	auto stuck =
	    std::async(std::launch::async, [&] { return host->VerifyBearerToken(Token("alice", "https://silent.test")); });
	silent.WaitForHits(1);
	CHECK(Took([&] {
		      CHECK(host->VerifyBearerToken(Token()).ok);
		      CHECK(Connect(host->ListenUri(), Token()).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
		      host->SweepNow();
		      host->Metrics();
		      CHECK(host->Sessions().size() == 1);
	      }) < 2000);
	CHECK(stuck.wait_for(Millis(0)) == std::future_status::timeout);
	CHECK_FALSE(stuck.get().ok);
}

// --- What is logged
// -------------------------------------------------------------------------------------------------------

TEST_CASE("the HTTP log has the requests without tokens, session ids and headers", "[host][log]") {
	LoopbackJwksServer jwks;
	auto db = OpenDb();
	REQUIRE_FALSE(Connection(*db).Query("CALL enable_logging('HTTP')")->HasError());
	Audited audited(jwks.Uri());
	auto host = QuackOauthHost::Start(*db->instance, audited.options);
	const auto token = Token();
	REQUIRE(Connect(host->ListenUri(), token).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
	string ids;
	auto listed = host->HostConnection().Query("SELECT connection_id FROM quack_active_connections()");
	vector<string> connection_ids;
	while (auto chunk = listed->Fetch()) {
		for (idx_t i = 0; i < chunk->size(); i++) {
			connection_ids.push_back(chunk->GetValue(0, i).ToString());
		}
		if (chunk->size() == 0) {
			break;
		}
	}
	REQUIRE(connection_ids.size() == 2); // the client's and the sentinel's
	REQUIRE(host->Revoke("https://issuer.test#alice") == 1);
	for (int i = 0; i < 500 && host->QuackSessionCount() > 0; i++) {
		host->SweepNow();
		std::this_thread::sleep_for(Millis(10));
	}
	CHECK(host->QuackSessionCount() == 0);
	CHECK(host->Metrics().termination_undelivered_total == 0);
	auto log = HttpLog(*host);
	for (int i = 0; i < 500 && Count(log, "/quack") < 3; i++) { // the entry of the last message may come a moment later
		std::this_thread::sleep_for(Millis(10));
		log = HttpLog(*host);
	}
	INFO(log);
	CHECK(Count(log, jwks.Uri()) == 1);
	CHECK(Count(log, "/quack") == 3); // the sentinel, CANCEL and DISCONNECT, each sent once
	CHECK(Count(log, "'headers': {}") == 2 * 4);
	CHECK(log.find(token) == string::npos);
	string audit;
	{
		std::lock_guard<std::mutex> guard(audited.mu);
		for (auto &record : audited.records) {
			audit += record.detail + record.principal + "\n";
		}
	}
	for (auto &id : connection_ids) {
		CHECK(log.find(id) == string::npos);
		CHECK(audit.find(id) == string::npos);
	}
	CHECK(audit.find(token) == string::npos);
}

// --- Messages to the own quack over TLS
// -----------------------------------------------------------------------------------

namespace {

struct Certificate {
	string cert, key; // PEM
};

string Pem(const std::function<void(BIO *)> &write) {
	BIO *bio = BIO_new(BIO_s_mem());
	write(bio);
	char *data = nullptr;
	const auto size = BIO_get_mem_data(bio, &data);
	string out(data, static_cast<size_t>(size));
	BIO_free(bio);
	return out;
}

// For the DNS name; signed by `authority`, or by itself.
Certificate Issue(const string &name, const Certificate *authority = nullptr) {
	static std::atomic<int> serial {1};
	EVP_PKEY *key = EVP_RSA_gen(2048);
	EVP_PKEY *signer = key;
	X509 *cert = X509_new();
	X509_set_version(cert, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(cert), serial++);
	X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
	X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
	X509_set_pubkey(cert, key);
	auto *subject = X509_get_subject_name(cert);
	X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(name.c_str()), -1,
	                           -1, 0);
	X509 *issuer = nullptr;
	if (authority) {
		BIO *bio = BIO_new_mem_buf(authority->cert.data(), static_cast<int>(authority->cert.size()));
		issuer = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		bio = BIO_new_mem_buf(authority->key.data(), static_cast<int>(authority->key.size()));
		signer = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
	}
	X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : subject);
	auto *names = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, ("DNS:" + name).c_str());
	X509_add_ext(cert, names, -1);
	X509_EXTENSION_free(names);
	REQUIRE(X509_sign(cert, signer, EVP_sha256()) > 0);
	Certificate out;
	out.cert = Pem([&](BIO *bio) { PEM_write_bio_X509(bio, cert); });
	out.key = Pem([&](BIO *bio) { PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr); });
	if (issuer) {
		X509_free(issuer);
		EVP_PKEY_free(signer);
	}
	X509_free(cert);
	EVP_PKEY_free(key);
	return out;
}

class Files {
public:
	Files()
	    : base((std::filesystem::temp_directory_path() / ("quack-oauth-" + std::to_string(std::random_device {}())))
		           .string()) {
	}
	~Files() {
		std::remove(Cert().c_str());
		std::remove(Key().c_str());
	}
	void Write(const string &cert, const string &key) {
		std::ofstream(Cert(), std::ios::binary) << cert;
		std::ofstream(Key(), std::ios::binary) << key;
	}
	string Cert() const {
		return base + "-cert.pem";
	}
	string Key() const {
		return base + "-key.pem";
	}

private:
	string base;
};

} // namespace

TEST_CASE("the host reaches its own quack over TLS whatever the certificate says", "[host][tls]") {
	LoopbackJwksServer jwks;
	const auto authority = Issue("authority.example");
	const auto leaf = Issue("gateway.example", &authority);
	const auto own = Issue("gateway.example");
	Files files;
	for (string listen : {"127.0.0.1", "0.0.0.0", "localhost"}) {
		for (string kind : {"for a DNS name", "from an authority", "a chain", "quack's own"}) {
			INFO(listen << ", " << kind);
			auto db = OpenDb();
			Audited audited(jwks.Uri());
			auto &options = audited.options;
			options.listen_uri = "quack:" + listen + ":0";
			options.tls = true;
			if (kind != "quack's own") {
				const auto &used = kind == "for a DNS name" ? own : leaf;
				files.Write(kind == "a chain" ? used.cert + authority.cert : used.cert, used.key);
				options.ssl_cert_file = files.Cert();
				options.ssl_key_file = files.Key();
			}
			auto host = QuackOauthHost::Start(*db->instance, options);
			if (kind != "quack's own") {
				// quack goes on with what it has read, and so does the host
				files.Write("replaced", "replaced");
			}
			REQUIRE(Connect(host->ListenUri(), Token(), true).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
			REQUIRE(host->QuackSessionCount() == 1);
			host->Revoke("https://issuer.test#alice");
			for (int i = 0; i < 500 && host->QuackSessionCount() > 0; i++) {
				host->SweepNow();
				std::this_thread::sleep_for(Millis(10));
			}
			CHECK(host->QuackSessionCount() == 0);
			CHECK(host->Metrics().termination_undelivered_total == 0);
		}
	}
}

TEST_CASE("the host does not talk to a listener with another certificate", "[host][tls]") {
	const auto one = Issue("localhost");
	const auto other = Issue("localhost");
	Files files;
	files.Write(one.cert, one.key);
	auto db = OpenDb();
	Audited audited("http://127.0.0.1:9/jwks");
	audited.options.tls = true;
	audited.options.ssl_cert_file = files.Cert();
	audited.options.ssl_key_file = files.Key();
	string expected;
	string content;
	SECTION("another one is in the file by now") {
		content = other.cert;
		expected = "the certificate of localhost is not trusted: it is not the pinned one";
	}
	SECTION("the file is not readable by now") {
		content = "no certificate";
		expected = "ssl_cert_file has no certificate that can be read";
	}
	hooks::Arm("start.after_serve", 0);
	auto started = std::async(std::launch::async, [&]() -> string {
		try {
			QuackOauthHost::Start(*db->instance, audited.options);
		} catch (const std::exception &error) {
			return ErrorData(error).RawMessage();
		}
		return "started";
	});
	REQUIRE(hooks::WaitParked("start.after_serve", 1, 30000));
	files.Write(content, one.key);
	hooks::Release("start.after_serve");
	CHECK(started.get().find("GW-A020 unavailable: the gateway could not verify its quack server") == 0);
	CHECK(audited.Details("serving_refused").find(expected) != string::npos);
	CHECK(QuackServers(*db) == 0);
}
