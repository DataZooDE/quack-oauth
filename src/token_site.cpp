#include "token_site.hpp"

namespace quack_oauth {

using datazoo::oauth2::ClientAuthentication;

TokenSite MakeTokenSite(const std::string &token_endpoint, const std::string &client_id,
                        const std::string &client_secret, const std::string &scope) {
	TokenSite site;
	site.provider.token_url = token_endpoint;
	site.provider.client_authentication = ClientAuthentication::BASIC;
	site.provider.basic_percent_encoded = false;
	// GitHub, which sends its errors with status 200
	site.provider.error_codes = {"bad_refresh_token", "bad_verification_code", "device_flow_disabled",
	                             "incorrect_client_credentials", "incorrect_device_code"};
	site.client.id = client_id;
	site.client.secret = client_secret;
	site.client.scope = scope;
	return site;
}

TokenSite WithClientInBody(TokenSite site) {
	if (site.client.id.empty()) {
		site.provider.client_authentication = ClientAuthentication::ABSENT;
		site.client.secret.clear();
	} else if (!site.client.secret.empty()) { // a public client is there anyway
		site.provider.token_params.emplace_back("client_id", site.client.id);
	}
	return site;
}

} // namespace quack_oauth
