#include "irods/private/http_api/openid.hpp"

#include "irods/private/http_api/globals.hpp"
#include "irods/private/http_api/common.hpp"
#include "irods/private/http_api/log.hpp"
#include "irods/private/http_api/transport.hpp"
#include "irods/private/http_api/version.hpp"

#include <boost/algorithm/string.hpp>
#include <fmt/format.h>
#include <fmt/ranges.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <stdexcept>
#include <unordered_map>

// clang-format off
namespace beast = boost::beast; // from <boost/beast.hpp>
namespace net   = boost::asio;  // from <boost/asio.hpp>
// clang-format on

namespace
{
	using jwks_type = jwt::jwks<jwt::traits::nlohmann_json>;

	//
	// JWKS cache
	//
	// The JWKS was previously fetched once into a function-local static and never
	// refreshed, which meant key rotation at the provider broke all logins until the
	// HTTP API was restarted, and a compromised key could not be rotated out.
	//

	struct jwks_cache_type
	{
		std::shared_mutex mtx;
		std::optional<jwks_type> jwks;
		std::chrono::steady_clock::time_point last_refresh{};
		std::chrono::steady_clock::time_point last_refresh_attempt{};
	}; // struct jwks_cache_type

	// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
	jwks_cache_type g_jwks_cache;

	// A client presenting tokens with unknown key ids must not be able to make the
	// HTTP API hammer the provider. Forced refreshes are limited to this cadence.
	constexpr std::chrono::seconds min_interval_between_forced_jwks_refreshes{60};

	//
	// Introspection cache
	//
	// Every request carrying an opaque token previously resulted in a synchronous
	// round-trip to the provider. Results are cached briefly, keyed by the SHA-256
	// of the token, so that a burst of requests from one client costs one round-trip.
	//

	struct introspection_cache_entry
	{
		std::optional<nlohmann::json> result;
		std::chrono::steady_clock::time_point expires_at;
	}; // struct introspection_cache_entry

	// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables)
	std::mutex g_introspection_cache_mtx;
	std::unordered_map<std::string, introspection_cache_entry> g_introspection_cache;
	// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

	// Upper bound on cached introspection results. This exists only to bound memory
	// if a client floods the server with distinct tokens.
	constexpr std::size_t max_cached_introspection_results = 10000;

	auto introspection_cache_timeout() -> std::chrono::seconds
	{
		static const auto seconds =
			irods::http::globals::oidc_configuration().value("introspection_cache_timeout_in_seconds", 60);
		return std::chrono::seconds{seconds};
	} // introspection_cache_timeout

	auto jwks_refresh_interval() -> std::chrono::seconds
	{
		static const auto seconds =
			irods::http::globals::oidc_configuration().value("jwks_refresh_interval_in_seconds", 3600);
		return std::chrono::seconds{seconds};
	} // jwks_refresh_interval

	auto sha256_hex(std::string_view _data) -> std::string
	{
		std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
		unsigned int digest_size = 0;

		if (1 != EVP_Digest(_data.data(), _data.size(), digest.data(), &digest_size, EVP_sha256(), nullptr)) {
			throw std::runtime_error{"SHA-256 digest failed."};
		}

		return fmt::format("{:02x}", fmt::join(std::span{digest.data(), digest_size}, ""));
	} // sha256_hex

	auto find_cached_introspection_result(const std::string& _key) -> std::optional<introspection_cache_entry>
	{
		const std::scoped_lock lk{g_introspection_cache_mtx};

		if (const auto iter = g_introspection_cache.find(_key); iter != std::end(g_introspection_cache)) {
			if (std::chrono::steady_clock::now() < iter->second.expires_at) {
				return iter->second;
			}

			g_introspection_cache.erase(iter);
		}

		return std::nullopt;
	} // find_cached_introspection_result

	auto cache_introspection_result(
		const std::string& _key,
		std::optional<nlohmann::json> _result,
		std::chrono::steady_clock::time_point _expires_at) -> void
	{
		const std::scoped_lock lk{g_introspection_cache_mtx};

		if (g_introspection_cache.size() >= max_cached_introspection_results) {
			const auto now = std::chrono::steady_clock::now();
			std::erase_if(g_introspection_cache, [&now](const auto& _item) { return now >= _item.second.expires_at; });

			if (g_introspection_cache.size() >= max_cached_introspection_results) {
				return;
			}
		}

		g_introspection_cache.insert_or_assign(_key, introspection_cache_entry{std::move(_result), _expires_at});
	} // cache_introspection_result
} // anonymous namespace

namespace irods::http::openid
{
	using jwt_verifier = jwt::verifier<jwt::default_clock, jwt::traits::nlohmann_json>;

	// NOLINTNEXTLINE(performance-unnecessary-value-param)
	auto create_oidc_request(boost::urls::url_view _url) -> beast::http::request<beast::http::string_body>
	{
		constexpr auto http_version_number{11};
		beast::http::request<beast::http::string_body> req{beast::http::verb::post, _url.path(), http_version_number};

		const auto port{irods::http::get_port_from_url(_url)};

		req.set(beast::http::field::host, create_host_field(_url, *port));
		req.set(beast::http::field::user_agent, irods::http::version::server_name);
		req.set(beast::http::field::content_type, "application/x-www-form-urlencoded");
		req.set(beast::http::field::accept, "application/json");
		req.keep_alive(false);
		req.prepare_payload();

		if (const auto secret_key{irods::http::globals::oidc_configuration().find("client_secret")};
		    secret_key != std::end(irods::http::globals::oidc_configuration()))
		{
			const auto format_bearer_token{[](std::string_view _client_id, std::string_view _client_secret) {
				auto encode_me{fmt::format("{}:{}", encode(_client_id), encode(_client_secret))};
				return safe_base64_encode(encode_me);
			}};

			const auto& client_id{
				irods::http::globals::oidc_configuration().at("client_id").get_ref<const std::string&>()};
			const auto& client_secret{secret_key->get_ref<const std::string&>()};
			const auto auth_string{fmt::format("Basic {}", format_bearer_token(client_id, client_secret))};

			req.set(beast::http::field::authorization, auth_string);
		}

		return req;
	} // create_oidc_request

	auto hit_introspection_endpoint(std::string _encoded_body) -> nlohmann::json
	{
		namespace logging = irods::http::log;

		const auto introspection_endpoint{irods::http::globals::oidc_endpoint_configuration()
		                                      .at("introspection_endpoint")
		                                      .get_ref<const std::string&>()};

		const auto parsed_uri{boost::urls::parse_uri(introspection_endpoint)};

		if (parsed_uri.has_error()) {
			logging::error(
				"{}: Error trying to parse introspection_endpoint [{}]. Please check configuration.",
				__func__,
				introspection_endpoint);
			return {{"error", "bad endpoint"}};
		}

		const auto url{*parsed_uri};
		const auto port{get_port_from_url(url)};

		// Addr
		net::io_context io_ctx;
		auto tcp_stream{irods::http::transport_factory(url.scheme_id(), io_ctx)};
		tcp_stream->connect(url.host(), *port);

		// Build Request
		auto req{create_oidc_request(url)};
		req.body() = std::move(_encoded_body);
		req.prepare_payload();

		// Send request & receive response
		auto res{tcp_stream->communicate(req)};

		// JSONize response
		auto body = nlohmann::json::parse(res.body());

		// Only the names of the returned members are logged. The values describe the
		// end user and the token and do not belong in the log.
		if (body.is_object()) {
			std::vector<std::string> members;
			members.reserve(body.size());
			for (const auto& [k, v] : body.items()) {
				members.push_back(k);
			}
			logging::debug("{}: Introspection response contains members: [{}]", __func__, fmt::join(members, ", "));
		}

		return body;
	} // hit_introspection_endpoint

	/// Validates an access token by calling the introspection endpoint. See
	/// validate_using_introspection_endpoint() for the caching wrapper.
	auto validate_using_introspection_endpoint_uncached(const std::string& _bearer_token)
		-> std::optional<nlohmann::json>;

	auto validate_using_introspection_endpoint(const std::string& _bearer_token) -> std::optional<nlohmann::json>
	{
		namespace logging = irods::http::log;

		const auto ttl = introspection_cache_timeout();

		if (ttl.count() <= 0) {
			try {
				return validate_using_introspection_endpoint_uncached(_bearer_token);
			}
			catch (const std::exception& e) {
				logging::error("{}: Error while contacting introspection endpoint: {}", __func__, e.what());
				return std::nullopt;
			}
		}

		const auto key = sha256_hex(_bearer_token);

		if (const auto cached = find_cached_introspection_result(key); cached) {
			logging::trace("{}: Using cached introspection result.", __func__);
			return cached->result;
		}

		std::optional<nlohmann::json> result;

		try {
			result = validate_using_introspection_endpoint_uncached(_bearer_token);
		}
		catch (const std::exception& e) {
			logging::error("{}: Error while contacting introspection endpoint: {}", __func__, e.what());
			return std::nullopt;
		}

		auto expires_at = std::chrono::steady_clock::now() + ttl;

		// Never cache a positive result beyond the token's own expiration.
		if (result) {
			if (const auto exp_iter = result->find("exp"); exp_iter != std::end(*result) && exp_iter->is_number()) {
				const auto exp_time = std::chrono::system_clock::time_point{std::chrono::seconds{exp_iter->get<std::time_t>()}};
				const auto remaining = exp_time - std::chrono::system_clock::now();
				if (remaining <= std::chrono::seconds{0}) {
					logging::warn("{}: Introspection reported an active token that has already expired.", __func__);
					return std::nullopt;
				}
				const auto remaining_steady = std::chrono::duration_cast<std::chrono::steady_clock::duration>(remaining);
				expires_at = std::min(expires_at, std::chrono::steady_clock::now() + remaining_steady);
			}
		}

		cache_introspection_result(key, result, expires_at);

		return result;
	} // validate_using_introspection_endpoint

	auto validate_using_introspection_endpoint_uncached(const std::string& _bearer_token)
		-> std::optional<nlohmann::json>
	{
		namespace logging = irods::http::log;

		const body_arguments args{{"token", _bearer_token}, {"token_type_hint", "access_token"}};

		auto json_res{hit_introspection_endpoint(url_encode_body(args))};

		// Check that the access token is active. If active is false or missing from
		// the response, reject the token.
		// The exact meaning of an active state may vary between OpenID Providers,
		// so we should assert the other attributes when available.
		if (const auto active_iter{json_res.find("active")};
		    active_iter == std::end(json_res) || !active_iter->get<bool>()) {
			logging::warn("{}: Access token is invalid or expired.", __func__);
			return std::nullopt;
		}

		// The rest of the members are optional, but validate the ones that do exist.
		// In total, there are 11 optional members defined by the RFC that may be used.

		// Token must not be used early if given 'not before' time.
		if (auto nbf_iter{json_res.find("nbf")}; nbf_iter != std::end(json_res)) {
			logging::trace("{}: Attempting [nbf] validation.", __func__);

			// Get current time
			const auto now{std::chrono::system_clock::now()};

			// Convert to appropriate representation
			const std::chrono::seconds nbf_seconds{nbf_iter->get<std::time_t>()};

			// Setup expire time
			const std::chrono::time_point<std::chrono::system_clock> not_before_time{nbf_seconds};

			// Reject tokens that are used too early
			if (now < not_before_time) {
				logging::warn("{}: Current time is before [nbf]. Validation failed.", __func__);
				return std::nullopt;
			}
		}

		// We should be part of the intended audience for the access token.
		if (const auto aud_iter{json_res.find("aud")}; aud_iter != std::end(json_res)) {
			logging::trace("{}: Attempting [aud] validation.", __func__);

			const nlohmann::json& client_id{irods::http::globals::oidc_configuration().at("client_id")};
			const nlohmann::json& aud{*aud_iter};

			if (aud.is_array()) {
				auto aud_list_iter{aud.items()};
				auto client_id_in_list{std::any_of(
					std::begin(aud_list_iter), std::end(aud_list_iter), [&client_id](const auto& _kvp) -> bool {
						return _kvp.value() == client_id;
					})};

				// If we are not in the list, reject the token
				if (!client_id_in_list) {
					logging::warn("{}: Could not find our [client_id] in [aud]. Validation failed.", __func__);
					return std::nullopt;
				}
			}
			else if (aud.get_ref<const std::string&>() != client_id.get_ref<const std::string&>()) {
				logging::warn("{}: Could not find our [client_id] in [aud]. Validation failed.", __func__);
				return std::nullopt;
			}
		}
		// Some IAM servers (e.g. keycloak) could be set up
		// to exclude 'aud' from a bearer token payload.
		// If no 'aud' was found in bearer token, do not accept.
		else if (auto strict_aud{
					 irods::http::globals::oidc_configuration().find("require_aud_member_from_introspection_endpoint")};
		         strict_aud != std::end(irods::http::globals::oidc_configuration()) && strict_aud->get<bool>())
		{
			logging::warn("{}: Bearer token payload is missing [aud]. Validation failed.", __func__);
			return std::nullopt;
		}

		// The 'iss' provided should match the 'issuer' retrieved from the OpenID Provider's
		// well-known endpoint.
		if (const auto iss_iter{json_res.find("iss")}; iss_iter != std::end(json_res)) {
			logging::trace("{}: Attempting [iss] validation.", __func__);
			if (iss_iter->get_ref<const std::string&>() !=
			    irods::http::globals::oidc_endpoint_configuration().at("issuer").get_ref<const std::string&>()) {
				logging::warn("{}: [iss] did not match OpenID Provider's [issuer]. Validation failed.", __func__);
				return std::nullopt;
			}
		}

		return json_res;
	} // validate_using_introspection_endpoint_uncached

	/// Fetches JWKs from the location specified by the OpenID Provider.
	///
	/// See OpenID Connect Discovery 1.0 Section 3 for info on jwks_uri.
	/// See RFC 7517 for more information on JSON Web Key (JWK).
	///
	/// \returns A std::string representing the JWKs from the OpenID Provider.
	auto fetch_jwks_from_openid_provider() -> std::string
	{
		namespace logging = irods::http::log;

		const auto jwks_uri{
			irods::http::globals::oidc_endpoint_configuration().at("jwks_uri").get_ref<const std::string&>()};

		const auto parsed_uri{boost::urls::parse_uri(jwks_uri)};

		if (parsed_uri.has_error()) {
			logging::error("{}: Error trying to parse jwks_uri [{}]. Please check configuration.", __func__, jwks_uri);
			throw std::runtime_error{"Invalid [jwks_uri]."};
		}

		const auto url{*parsed_uri};
		const auto port{get_port_from_url(url)};

		// Addr
		net::io_context io_ctx;
		auto tcp_stream{irods::http::transport_factory(url.scheme_id(), io_ctx)};
		tcp_stream->connect(url.host(), *port);

		// Build Request
		constexpr auto http_version_number{11};
		beast::http::request<beast::http::string_body> req{beast::http::verb::get, url.path(), http_version_number};
		req.set(beast::http::field::host, irods::http::create_host_field(url, *port));
		req.set(beast::http::field::user_agent, irods::http::version::server_name);
		req.set(beast::http::field::accept, "application/json");
		req.keep_alive(false);
		req.prepare_payload();

		// Send request and receive response
		auto res{tcp_stream->communicate(req)};

		logging::debug("{}: Received the following response: [{}]", __func__, res.body());

		return res.body();
	} // fetch_jwks_from_openid_provider

	auto refresh_jwks() -> bool
	{
		namespace logging = irods::http::log;

		{
			const std::scoped_lock lk{g_jwks_cache.mtx};
			g_jwks_cache.last_refresh_attempt = std::chrono::steady_clock::now();
		}

		try {
			// Fetch and parse outside of the lock. Network I/O must never block readers.
			auto jwks = jwt::parse_jwks<jwt::traits::nlohmann_json>(fetch_jwks_from_openid_provider());

			const std::scoped_lock lk{g_jwks_cache.mtx};
			g_jwks_cache.jwks = std::move(jwks);
			g_jwks_cache.last_refresh = std::chrono::steady_clock::now();
			logging::debug("{}: JWKS cache refreshed.", __func__);
			return true;
		}
		catch (const std::exception& e) {
			logging::error("{}: Could not refresh JWKS from OpenID Provider: {}", __func__, e.what());
			return false;
		}
	} // refresh_jwks

	/// Returns a copy of the cached JWKS, fetching it first if the cache is empty.
	///
	/// \param[in] _force If true, a refresh is attempted before returning, subject to a
	///                   minimum interval between forced refreshes.
	auto get_jwks(bool _force) -> std::optional<jwks_type>
	{
		bool needs_refresh = false;

		{
			const std::shared_lock lk{g_jwks_cache.mtx};
			const auto now = std::chrono::steady_clock::now();

			if (!g_jwks_cache.jwks) {
				needs_refresh = (now - g_jwks_cache.last_refresh_attempt >= min_interval_between_forced_jwks_refreshes) ||
				                g_jwks_cache.last_refresh_attempt == std::chrono::steady_clock::time_point{};
			}
			else if (_force) {
				needs_refresh = now - g_jwks_cache.last_refresh_attempt >= min_interval_between_forced_jwks_refreshes;
			}
		}

		if (needs_refresh) {
			refresh_jwks();
		}

		const std::shared_lock lk{g_jwks_cache.mtx};
		return g_jwks_cache.jwks;
	} // get_jwks

	auto periodic_maintenance() -> void
	{
		namespace logging = irods::http::log;

		{
			const std::scoped_lock lk{g_introspection_cache_mtx};
			const auto now = std::chrono::steady_clock::now();
			const auto n = std::erase_if(
				g_introspection_cache, [&now](const auto& _item) { return now >= _item.second.expires_at; });
			if (n > 0) {
				logging::trace("{}: Evicted [{}] expired introspection results.", __func__, n);
			}
		}

		const auto& validation_method =
			irods::http::globals::oidc_configuration().at("access_token_validation_method").get_ref<const std::string&>();

		if (validation_method != "local_validation") {
			return;
		}

		bool stale = false;

		{
			const std::shared_lock lk{g_jwks_cache.mtx};
			stale = !g_jwks_cache.jwks ||
			        std::chrono::steady_clock::now() - g_jwks_cache.last_refresh >= jwks_refresh_interval();
		}

		if (stale) {
			refresh_jwks();
		}
	} // periodic_maintenance

	/// Adds the specified symmetric algorithm \p _alg to the verifier \p _verifier, using the secrets provided in the
	/// HTTP API configuration.
	///
	/// See RFC 7518 for details on JSON Web Algorithms (JWA).
	///
	/// \param[in,out] _verifier The jwt_verifier to add additional verification algorithms to.
	/// \param[in]     _alg      The signing algorithm requested by the signed JWT.
	auto add_symmetric_algorithm(jwt_verifier& _verifier, std::string_view _alg) -> void
	{
		namespace logging = irods::http::log;

		auto algorithm_family{_alg.substr(0, 2)};
		auto algorithm_specifics{_alg.substr(2)};

		// The secret used to sign the JWT.
		// Depending on the server configuration, and the token type,
		// the key will be set appropriately. If no secret is
		// available, symmetric validation cannot be performed.
		std::string key;

		// Use a access_token_secret if provided. It should be base64url encoded, as the key might
		// not be ASCII printable.
		if (auto access_token_secret{irods::http::globals::oidc_configuration().find("access_token_secret")};
		    access_token_secret != std::end(irods::http::globals::oidc_configuration()))
		{
			key = jwt::base::decode<jwt::alphabet::base64url>(
				jwt::base::pad<jwt::alphabet::base64url>(access_token_secret->get_ref<const std::string&>()));
		}
		else {
			logging::warn("{}: No secret provided. Unable to use symmetric algorithms.", __func__);
			return;
		}

		if (algorithm_family == "HS") {
			if (algorithm_specifics == "256") {
				logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
				_verifier.allow_algorithm(jwt::algorithm::hs256(key));
			}
			else if (algorithm_specifics == "384") {
				logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
				_verifier.allow_algorithm(jwt::algorithm::hs384(key));
			}
			else if (algorithm_specifics == "512") {
				logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
				_verifier.allow_algorithm(jwt::algorithm::hs512(key));
			}
			else {
				logging::warn("{}: Algorithm [{}] is not supported.", __func__, _alg);
			}
			return;
		}

		logging::warn("{}: Algorithm [{}] is not supported.", __func__, _alg);
	} // add_symmetric_algorithm

	/// Adds the specified asymmetric algorithm \p _alg to the verifier \p _verifier, using the additional information
	/// provided by the JWK \p _jwk.
	///
	/// See RFC 7518 for details on JSON Web Algorithms (JWA).
	///
	/// \param[in,out] _verifier The jwt_verifier to add additional verification algorithms to.
	/// \param[in]     _jwk      The JWK containing the required JWA information.
	/// \param[in]     _alg      The signing algorithm requested by the signed JWT.
	auto add_asymmetric_algorithm_from_jwk(
		jwt_verifier& _verifier,
		const jwt::jwk<jwt::traits::nlohmann_json>& _jwk,
		std::string_view _alg) -> void
	{
		namespace logging = irods::http::log;

		auto algorithm_family{_alg.substr(0, 2)};
		auto algorithm_specifics{_alg.substr(2)};

		if (algorithm_family == "RS" || algorithm_family == "PS") {
			logging::trace(
				"{}: Detected [{}], attempting extraction of attributes from JWK...", __func__, algorithm_family);

			// Get modulus parameter (JWA Section 6.3.1)
			auto mod{_jwk.get_jwk_claim("n").as_string()};

			// Get exponent parameter (JWA Section 6.3.1)
			auto exp{_jwk.get_jwk_claim("e").as_string()};

			// Create public key
			auto pub_key{jwt::helper::create_public_key_from_rsa_components(mod, exp)};

			// Add verification algorithm
			// NOLINTNEXTLINE(bugprone-branch-clone)
			if (algorithm_family == "RS") {
				// NOLINTNEXTLINE(bugprone-branch-clone)
				if (algorithm_specifics == "256") {
					logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
					_verifier.allow_algorithm(jwt::algorithm::rs256(pub_key));
				}
				else if (algorithm_specifics == "384") {
					logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
					_verifier.allow_algorithm(jwt::algorithm::rs384(pub_key));
				}
				else if (algorithm_specifics == "512") {
					logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
					_verifier.allow_algorithm(jwt::algorithm::rs512(pub_key));
				}
				else {
					logging::warn("{}: Algorithm [{}] is not supported.", __func__, _alg);
				}
			}
			// "PS"
			else {
				// NOLINTNEXTLINE(bugprone-branch-clone)
				if (algorithm_specifics == "256") {
					logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
					_verifier.allow_algorithm(jwt::algorithm::ps256(pub_key));
				}
				else if (algorithm_specifics == "384") {
					logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
					_verifier.allow_algorithm(jwt::algorithm::ps384(pub_key));
				}
				else if (algorithm_specifics == "512") {
					logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
					_verifier.allow_algorithm(jwt::algorithm::ps512(pub_key));
				}
				else {
					logging::warn("{}: Algorithm [{}] is not supported.", __func__, _alg);
				}
			}
			return;
		}
		if (algorithm_family == "ES") {
			logging::trace("{}: Detected [ES], attempting extraction of attributes from JWK...", __func__);

			// Get curve parameter (JWA Section 6.2.1)
			auto crv{_jwk.get_curve()};

			// Get x coordinate parameter (JWA Section 6.2.1)
			auto x{_jwk.get_jwk_claim("x").as_string()};

			// Get y coordinate parameter (JWA Section 6.2.1)
			// MUST be present if 'crv' is 'P-256', 'P-384', or 'P-521' (JWA Section 6.2.1)
			auto y{_jwk.get_jwk_claim("y").as_string()};

			// Create public key
			auto pub_key{jwt::helper::create_public_key_from_ec_components(crv, x, y)};

			// Add verification algorithm
			// NOLINTNEXTLINE(bugprone-branch-clone)
			if (algorithm_specifics == "256") {
				logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
				_verifier.allow_algorithm(jwt::algorithm::es256(pub_key));
			}
			else if (algorithm_specifics == "384") {
				logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
				_verifier.allow_algorithm(jwt::algorithm::es384(pub_key));
			}
			else if (algorithm_specifics == "512") {
				logging::trace("{}: Adding [{}] to allowed verification algorithms.", __func__, _alg);
				_verifier.allow_algorithm(jwt::algorithm::es512(pub_key));
			}
			else {
				logging::warn("{}: Algorithm [{}] is not supported.", __func__, _alg);
			}
			return;
		}

		logging::warn("{}: Algorithm [{}] is not supported.", __func__, _alg);
	} // add_asymmetric_algorithm_from_jwk

	/// Adds verification algorithm(s) to the \p _verifier based on either the given 'kid' or algorthims matching
	/// the family of the desired algorithm \p _alg.
	///
	/// See RFC 7518 for details on JSON Web Algorithms (JWA).
	///
	/// \param[in,out] _verifier The jwt_verifier to add additional verification algorithms to.
	/// \param[in]     _jwks     The JWKs to search through.
	/// \param[in]     _jwt      The decoded JWT that needs to be verified.
	///
	/// \returns A reference to the provided jwt_verifier, \p _verifier, allowing for chaining.
	auto add_algorithms_to_verifier(
		jwt_verifier& _verifier,
		const jwt::jwks<jwt::traits::nlohmann_json>& _jwks,
		const jwt::decoded_jwt<jwt::traits::nlohmann_json>& _jwt) -> jwt_verifier&
	{
		namespace logging = irods::http::log;

		const auto alg{_jwt.get_algorithm()};

		// Get the JWK the access token was signed with. This is optional.
		// See RFC 7515 Section 4.1.4
		if (_jwt.has_key_id()) {
			auto key_id{_jwt.get_key_id()};
			if (_jwks.has_jwk(key_id)) {
				auto jwk{_jwks.get_jwk(key_id)};
				add_asymmetric_algorithm_from_jwk(_verifier, jwk, alg);

				return _verifier;
			}
			logging::warn("{}: Could not find the desired [kid] in the JWKs list.", __func__);
		}
		// We cannot pick out the specific key used, go through entire list of JWKs

		// The first two characters of 'alg' should give us
		// enough information to get the algorithm 'family'
		const auto algorithm_family{alg.substr(0, 2)};

		// 'kty' string to search for in JWK
		// The only valid values are 'EC', 'RSA', and 'oct'
		// See (JWA Section 6.1) for the table of valid values
		std::string search_string;

		// RSA family (JWA Section 3.1)
		if (algorithm_family == "RS" || algorithm_family == "PS") {
			// 'kty' string for RSA (JWA Section 6.1)
			search_string = "RSA";
		}
		// EC family (JWA Section 3.1)
		else if (algorithm_family == "ES") {
			// 'kty' string for Elliptic Curve (JWA Section 6.1)
			search_string = "EC";
		}
		// Symmetric algo (JWA Section 3.1)
		else if (algorithm_family == "HS") {
			add_symmetric_algorithm(_verifier, alg);
			return _verifier;
		}
		// Not a valid or supported algorithm
		else {
			logging::error("{}: 'alg' of [{}] is unsupported.", __func__, alg);
			return _verifier;
		}

		// Go through entire key set
		std::for_each(
			std::cbegin(_jwks),
			std::cend(_jwks),
			[fn = __func__, &_verifier, &alg, &search_string](const auto& _jwk) -> void {
				// Check the optional claims first
			    // Skip JWK if 'use' is not for signing 'sig'
			    // See JWK Section 4.2
				if (_jwk.has_use() && _jwk.get_use() != "sig") {
					logging::trace("{}: JWK not a signing key, ignoring.", fn);
					return;
				}
				// JWK might have 'key_ops', try to select keys based off of this
			    // See JWK Section 4.3
				if (_jwk.has_key_operations() && !_jwk.get_key_operations().contains("verify")) {
					logging::trace("{}: JWK not a key used for verification, ignoring.", fn);
					return;
				}

				if (_jwk.has_algorithm()) {
					// Add the algorithm if 'alg' matches desired.
					if (_jwk.get_algorithm() == alg) {
						add_asymmetric_algorithm_from_jwk(_verifier, _jwk, alg);
						return;
					}

					logging::trace("{}: JWK [alg] does not match JWT [alg], ignoring.", fn);
					return;
				}

				// Fallback to required claim
				if (_jwk.has_key_type()) {
					// Extract the 'kty' of the JWK, compare to desired 'kty'
					if (_jwk.get_key_type() == search_string) {
						add_asymmetric_algorithm_from_jwk(_verifier, _jwk, alg);
						return;
					}

					logging::trace("{}: JWK [kty] does not match JWT desired [kty], ignoring.", fn);
					return;
				}

				logging::error("{}: Invalid JWK, missing [kty] claim. Ignoring.", fn);
			});

		// Allow for chaining
		return _verifier;
	} // add_algorithms_to_verifier

	auto validate_using_local_validation(const jwt::decoded_jwt<jwt::traits::nlohmann_json>& _jwt)
		-> std::optional<nlohmann::json>
	{
		namespace logging = irods::http::log;

		try {
			// Handling missing 'typ'
			if (!_jwt.has_type()) {
				logging::error("{}: invalid JWT, missing [typ].", __func__);
				return std::nullopt;
			}

			// 'typ' is case insensitive
			auto token_type{boost::to_lower_copy<std::string>(_jwt.get_type())};

			// Manually verify 'typ' matches what is specified in OJWT (RFC 9068 Section 4).
			//
			// 'JWT' is accepted for compatibility with providers that predate RFC 9068, but
			// only when the token does not look like an OpenID Connect ID Token. ID Tokens are
			// issued to the same client_id by the same issuer and would otherwise pass every
			// check below, even though they are routinely exposed to browsers and logs and are
			// not meant to grant access to resources. Administrators who control the provider
			// can require 'at+jwt' outright via [require_at_jwt_type].
			static const auto require_at_jwt_type =
				irods::http::globals::oidc_configuration().value("require_at_jwt_type", false);

			const auto is_at_jwt = (token_type == "at+jwt" || token_type == "application/at+jwt");

			if (!is_at_jwt) {
				if (token_type != "jwt" || require_at_jwt_type) {
					logging::error("{}: Access Token with [typ] of type [{}] is not supported.", __func__, token_type);
					return std::nullopt;
				}

				// OpenID Connect Core 1.0 Sections 2, 3.1.3.6 and 3.3.2.11: these claims are
				// defined for ID Tokens and never appear in access tokens.
				for (const auto* id_token_claim : {"nonce", "at_hash", "c_hash"}) {
					if (_jwt.has_payload_claim(id_token_claim)) {
						logging::error(
							"{}: Token carries ID Token claim [{}]. ID Tokens are not accepted as access tokens.",
							__func__,
							id_token_claim);
						return std::nullopt;
					}
				}

				// Some providers (e.g. Keycloak) mark ID Tokens with a [typ] payload claim of "ID".
				if (_jwt.has_payload_claim("typ")) {
					const auto& payload_typ = _jwt.get_payload_claim("typ");
					if (payload_typ.get_type() == jwt::json::type::string &&
					    boost::iequals(payload_typ.as_string(), "ID"))
					{
						logging::error("{}: Token is an ID Token. ID Tokens are not accepted as access tokens.", __func__);
						return std::nullopt;
					}
				}
			}

			// We do not currently support JWEs
			// See JWE Section 4.1.2
			if (_jwt.has_header_claim("enc")) {
				logging::error("{}: JWE is not supported.", __func__);
				return std::nullopt;
			}

			// We do not support nested JWTs
			// This is typically used in JWTs that are signed and then encrypted
			// See JWT Section 5.2
			if (_jwt.has_content_type() && boost::to_lower_copy<std::string>(_jwt.get_content_type()) == "jwt") {
				logging::error("{}: Nested JWTs are not supported.", __func__);
				return std::nullopt;
			}

			// Handle missing 'alg'
			// See JWS Section 4.1.1
			if (!_jwt.has_algorithm()) {
				logging::error("{}: Invalid JWT, missing [alg].", __func__);
				return std::nullopt;
			}

			// Use the 'alg' specified in the access token
			auto alg{_jwt.get_algorithm()};

			// Reject 'alg' type of 'none'
			// While ID Tokens may support 'none', specific conditions must be met,
			// and these conditions are not met in our case.
			// See OJWT Section 4 and OIDC Section 2
			if (alg == "none") {
				logging::error("{}: JWT with [alg] of type [none] is not supported.", __func__);
				return std::nullopt;
			}

			// Reject JWT with JWS 'crit', we do not support extensions using 'crit' at this moment
			// See JWS Section 4.1.11
			if (_jwt.has_header_claim("crit")) {
				logging::error(
					"{}: JWT with unsupported [crit] claim provided: [{}].",
					__func__,
					_jwt.get_header_claim("crit").as_string());
				return std::nullopt;
			}

			// Obtain the JWKS discovered from the OpenID Provider. If the token names a key
			// id that is not in the cache, the provider may have rotated keys, so one
			// (rate-limited) refresh is attempted before rejecting the token.
			auto jwks = get_jwks(false);

			if (jwks && _jwt.has_key_id() && !jwks->has_jwk(_jwt.get_key_id())) {
				logging::debug("{}: Unknown [kid]. Refreshing JWKS.", __func__);
				jwks = get_jwks(true);
			}

			if (!jwks) {
				logging::error("{}: JWKS is unavailable. Cannot validate token.", __func__);
				return std::nullopt;
			}

			// Begin building up the JWT verifier...
			auto verifier{
				jwt::verify<jwt::traits::nlohmann_json>()
					// Token MUST have issuer match what is defined by the OpenID Provider
					.with_issuer(
						irods::http::globals::oidc_endpoint_configuration().at("issuer").get_ref<const std::string&>())
					// 'aud' MUST contain identifier we expect (ourselves)
					.with_audience(
						irods::http::globals::oidc_configuration().at("client_id").get_ref<const std::string&>())};

			add_algorithms_to_verifier(verifier, *jwks, _jwt);

			// Attempt token validation
			std::error_code ec;
			verifier.verify(_jwt, ec);

			if (ec) {
				logging::error("{}: JWT verification failed [{}].", __func__, ec.message());
				return std::nullopt;
			}

			logging::trace("{}: JWT verification succeeded.", __func__);
			return _jwt.get_payload_json();
		}
		catch (const std::exception& e) {
			logging::error("{}: Unexpected exception [{}]", __func__, e.what());
			return std::nullopt;
		}
	} // validate_using_local_validation
} //namespace irods::http::openid
