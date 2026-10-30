#include "irods/private/http_api/handlers.hpp"

#include "irods/private/http_api/common.hpp"
#include "irods/private/http_api/globals.hpp"
#include "irods/private/http_api/log.hpp"
#include "irods/private/http_api/process_stash.hpp"
#include "irods/private/http_api/rate_limiter.hpp"
#include "irods/private/http_api/openid.hpp"
#include "irods/private/http_api/session.hpp"
#include "irods/private/http_api/transport.hpp"
#include "irods/private/http_api/version.hpp"

#include <irods/base64.hpp>
#include <irods/check_auth_credentials.h>
#include <irods/client_connection.hpp>
#include <irods/irods_at_scope_exit.hpp>
#include <irods/irods_exception.hpp>
#include <irods/irods_version.h>
#include <irods/rcConnect.h>
#include <irods/user_administration.hpp>

#ifdef IRODS_DEV_PACKAGE_IS_AT_LEAST_IRODS_5
#  include <irods/authenticate.h>
#  include <irods/irods_auth_constants.hpp> // For AUTH_PASSWORD_KEY.
#endif // IRODS_DEV_PACKAGE_IS_AT_LEAST_IRODS_5

#include <boost/algorithm/string.hpp>
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/beast/http.hpp>
#include <boost/url/parse.hpp>

#include <iterator>
#include <nlohmann/json.hpp>

#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/traits.h>

#include <fmt/core.h>

#include <curl/curl.h>
#include <curl/urlapi.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

// clang-format off
namespace net     = boost::asio;  // from <boost/asio.hpp>
namespace logging = irods::http::log;
// clang-format on

namespace irods::http::handler
{
	auto decode_username_and_password(std::string_view _encoded_data) -> std::pair<std::string, std::string>
	{
		std::string authorization{_encoded_data};
		boost::trim(authorization);

		// Large enough for the longest username#zone and password iRODS accepts, with room
		// to spare. Inputs that do not fit, or that are not valid base64, are rejected rather
		// than processed as a partially decoded buffer.
		constexpr auto max_creds_size = 1024;
		std::uint64_t size{max_creds_size};
		std::array<std::uint8_t, max_creds_size> creds{};
		// NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
		const auto ec = irods::base64_decode(
			reinterpret_cast<unsigned char*>(authorization.data()), authorization.size(), creds.data(), &size);

		if (ec != 0 || size > max_creds_size) {
			logging::debug("{}: Could not decode Basic credentials: base64 error code=[{}].", __func__, ec);
			return {"", ""};
		}

		// NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
		std::string_view sv{reinterpret_cast<char*>(creds.data()), size};

		const auto colon = sv.find(':');
		if (colon == std::string_view::npos) {
			return {"", ""};
		}

		std::string username{sv.substr(0, colon)};
		std::string password{sv.substr(colon + 1)};

		return {std::move(username), std::move(password)};
	}

	namespace
	{
		// Builds the response for a client that has exceeded an authentication rate limit.
		auto too_many_attempts(const request_type& _req) -> response_type
		{
			response_type res{status_type::too_many_requests, _req.version()};
			res.set(field_type::server, irods::http::version::server_name);
			res.set(
				field_type::retry_after, std::to_string(irods::http::rate_limiter::configured_limits().window.count()));
			res.keep_alive(_req.keep_alive());
			res.prepare_payload();
			return res;
		} // too_many_attempts

		// Issues a bearer token for _username, or returns an error response if the server
		// has reached the configured maximum number of outstanding tokens.
		auto issue_bearer_token(const request_type& _req, std::string _username, int _timeout_in_seconds)
			-> response_type
		{
			static const auto max_tokens = irods::http::globals::configuration()
			                                   .at("http_server")
			                                   .at("authentication")
			                                   .value("max_number_of_bearer_tokens", 10000);

			// The check is advisory rather than exact: concurrent requests may overshoot the
			// limit by a handful of entries, which is acceptable for a resource guard.
			if (std::cmp_greater_equal(irods::http::process_stash::size(), max_tokens)) {
				logging::error(
					"{}: Maximum number of bearer tokens [{}] reached. Rejecting request.", __func__, max_tokens);
				response_type res{status_type::service_unavailable, _req.version()};
				res.set(field_type::server, irods::http::version::server_name);
				res.keep_alive(_req.keep_alive());
				res.prepare_payload();
				return res;
			}

			auto bearer_token = irods::http::process_stash::insert(authenticated_client_info{
				.auth_scheme = authorization_scheme::basic,
				.username = std::move(_username),
				.expires_at = std::chrono::steady_clock::now() + std::chrono::seconds{_timeout_in_seconds}});

			response_type res{status_type::ok, _req.version()};
			res.set(field_type::server, irods::http::version::server_name);
			res.set(field_type::content_type, "text/plain");
			res.keep_alive(_req.keep_alive());
			res.body() = std::move(bearer_token);
			res.prepare_payload();
			return res;
		} // issue_bearer_token
	} // anonymous namespace

	IRODS_HTTP_API_ENDPOINT_ENTRY_FUNCTION_SIGNATURE(authentication)
	{
		// Handle posts
		if (_req.method() == boost::beast::http::verb::post) {
			// Throttle attempts per client address before any work is done. This also
			// covers malformed requests so that they cannot be used to tie up resources.
			if (!irods::http::rate_limiter::record_attempt(_sess_ptr->ip())) {
				logging::warn(*_sess_ptr, "{}: Too many authentication attempts from client address.", __func__);
				return _sess_ptr->send(too_many_attempts(_req));
			}

			irods::http::globals::background_task([fn = __func__, _sess_ptr, _req = std::move(_req)] {
				const auto& hdrs{_req.base()};
				const auto iter{hdrs.find("authorization")};

				if (iter == std::end(hdrs)) {
					return _sess_ptr->send(fail(status_type::bad_request));
				}

				// Bearer case: the only supported operation is "logout", which revokes the
				// presented token immediately instead of waiting for it to expire.
				if (iter->value().starts_with("Bearer ")) {
					constexpr auto bearer_scheme_prefix_size = 7;
					std::string token{iter->value().substr(bearer_scheme_prefix_size)};
					boost::trim(token);

					irods::http::query_arguments_type args;
					try {
						if (boost::istarts_with(hdrs["content-type"], "application/x-www-form-urlencoded")) {
							args = irods::http::parse_urlencoded_data(_req.body());
						}
					}
					catch (const std::exception& e) {
						logging::error(*_sess_ptr, "{}: Could not parse request body: {}", fn, e.what());
						return _sess_ptr->send(fail(status_type::bad_request));
					}

					const auto op_iter = args.find("op");
					if (op_iter == std::end(args) || op_iter->second != "logout") {
						logging::error(*_sess_ptr, "{}: Bearer scheme requires [op=logout].", fn);
						return _sess_ptr->send(fail(status_type::bad_request));
					}

					if (!irods::http::process_stash::erase(token)) {
						logging::debug(
							*_sess_ptr,
							"{}: Logout requested for unknown bearer token [{}].",
							fn,
							irods::http::token_fingerprint(token));
						return _sess_ptr->send(fail(status_type::unauthorized));
					}

					logging::info(
						*_sess_ptr, "{}: Revoked bearer token [{}].", fn, irods::http::token_fingerprint(token));

					response_type res{status_type::ok, _req.version()};
					res.set(field_type::server, irods::http::version::server_name);
					res.keep_alive(_req.keep_alive());
					res.prepare_payload();
					return _sess_ptr->send(std::move(res));
				}

				// Basic Auth case
				if (const auto pos{iter->value().find("Basic ")}; pos != std::string_view::npos) {
					constexpr auto basic_auth_scheme_prefix_size = 6;
					auto [username, password]{
						decode_username_and_password(iter->value().substr(pos + basic_auth_scheme_prefix_size))};

					static const auto seconds =
						irods::http::globals::configuration()
							.at(nlohmann::json::json_pointer{"/http_server/authentication/basic/timeout_in_seconds"})
							.get<int>();

					if (username.empty()) {
						return _sess_ptr->send(fail(status_type::unauthorized));
					}

					// Reject attempts for accounts that have accumulated too many recent failures
					// without contacting iRODS. This bounds the rate of online password guessing
					// against a single account regardless of how many client addresses are used.
					if (irods::http::rate_limiter::is_user_locked_out(username)) {
						logging::warn(
							*_sess_ptr, "{}: Too many failed authentication attempts for user [{}].", fn, username);
						return _sess_ptr->send(too_many_attempts(_req));
					}

					// The anonymous user account must be handled in a special way because rc_check_auth_credentials
					// doesn't support it. Instead, the HTTP API confirms that the anonymous account exists and is
					// usable by switching a connection to it. A token is only issued if that succeeds.
					if ("anonymous" == username && password.empty()) {
						logging::trace(*_sess_ptr, "{}: Detected the anonymous user account.", fn);

						try {
							auto conn = irods::get_connection(username);
						}
						catch (const irods::exception& e) {
							logging::error(
								*_sess_ptr,
								"{}: Anonymous user account is not available: {}",
								fn,
								e.client_display_what());
							irods::http::rate_limiter::record_failure(username);
							return _sess_ptr->send(fail(status_type::unauthorized));
						}
						catch (const std::exception& e) {
							logging::error(*_sess_ptr, "{}: Anonymous user account is not available: {}", fn, e.what());
							irods::http::rate_limiter::record_failure(username);
							return _sess_ptr->send(fail(status_type::unauthorized));
						}

						return _sess_ptr->send(issue_bearer_token(_req, std::move(username), seconds));
					}

					if (password.empty()) {
						irods::http::rate_limiter::record_failure(username);
						return _sess_ptr->send(fail(status_type::unauthorized));
					}

					bool login_successful = false;

					try {
						using json_pointer = nlohmann::json::json_pointer;

						static const auto& config = irods::http::globals::configuration();
						static const auto& rodsadmin_username =
							config.at(json_pointer{"/irods_client/proxy_admin_account/username"})
								.get_ref<const std::string&>();
						static const auto& rodsadmin_password =
							config.at(json_pointer{"/irods_client/proxy_admin_account/password"})
								.get_ref<const std::string&>();
						static const auto& zone =
							config.at(json_pointer{"/irods_client/zone"}).get_ref<const std::string&>();

						if (config.at(json_pointer{"/irods_client/enable_4_2_compatibility"}).get<bool>()) {
							// When operating in 4.2 compatibility mode, all we can do is create a new iRODS connection
							// and authenticate using the client's username and password. iRODS 4.2 does not provide an
							// API for checking native authentication credentials.

							const auto& host =
								config.at(json_pointer{"/irods_client/host"}).get_ref<const std::string&>();
							const auto port = config.at(json_pointer{"/irods_client/port"}).get<int>();

							irods::experimental::client_connection conn{
								irods::experimental::defer_authentication, host, port, {username, zone}};

#ifdef IRODS_DEV_PACKAGE_IS_AT_LEAST_IRODS_5
							// clang-format off
							login_successful =
								(rc_authenticate_client(
									 static_cast<RcComm*>(conn),
									 nlohmann::json{
										 {"scheme", "native"},
										 {irods::AUTH_PASSWORD_KEY, password},
									 }.dump().c_str()) == 0);
							// clang-format on
#else
							login_successful =
								(clientLoginWithPassword(static_cast<RcComm*>(conn), password.data()) == 0);
#endif // IRODS_DEV_PACKAGE_IS_AT_LEAST_IRODS_5
						}
						else {
							// If we're in this branch, assume we're talking to an iRODS 4.3.1+ server. Therefore, we
							// can use existing iRODS connections to verify the correctness of client provided
							// credentials for native authentication.

							CheckAuthCredentialsInput input{};
							irods::strncpy_null_terminated(input.username, username.c_str());
							irods::strncpy_null_terminated(input.zone, zone.c_str());

							namespace adm = irods::experimental::administration;
							const adm::user_password_property prop{password, rodsadmin_password};
							const auto obfuscated_password =
								irods::experimental::administration::obfuscate_password(prop);
							irods::strncpy_null_terminated(input.password, obfuscated_password.c_str());

							int* correct{};

							// NOLINTNEXTLINE(cppcoreguidelines-owning-memory, cppcoreguidelines-no-malloc)
							irods::at_scope_exit free_memory{[&correct] { std::free(correct); }};

							auto conn = irods::get_connection(rodsadmin_username);

							if (const auto ec = rc_check_auth_credentials(static_cast<RcComm*>(conn), &input, &correct);
							    ec < 0)
							{
								logging::error(
									*_sess_ptr,
									"{}: Error verifying native authentication credentials for user [{}]: error code "
									"[{}].",
									fn,
									username,
									ec);
							}
							else {
								logging::debug(*_sess_ptr, "{}: correct = [{}]", fn, fmt::ptr(correct));
								logging::debug(*_sess_ptr, "{}: *correct = [{}]", fn, (correct ? *correct : -1));
								login_successful = (correct && 1 == *correct);
							}
						}
					}
					catch (const irods::exception& e) {
						logging::error(
							*_sess_ptr,
							"{}: Error verifying native authentication credentials for user [{}]: {}",
							fn,
							username,
							e.client_display_what());
					}
					catch (const std::exception& e) {
						logging::error(
							*_sess_ptr,
							"{}: Error verifying native authentication credentials for user [{}]: {}",
							fn,
							username,
							e.what());
					}

					if (!login_successful) {
						irods::http::rate_limiter::record_failure(username);
						return _sess_ptr->send(fail(status_type::unauthorized));
					}

					return _sess_ptr->send(issue_bearer_token(_req, std::move(username), seconds));
				}

				// Fail case
				return _sess_ptr->send(fail(status_type::bad_request));
			});
		}
		else {
			// Nothing recognized
			logging::error(*_sess_ptr, "{}: HTTP method not supported.", __func__);
			return _sess_ptr->send(fail(status_type::method_not_allowed));
		}
	} // authentication
} //namespace irods::http::handler
