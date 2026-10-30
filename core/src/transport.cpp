#include "irods/private/http_api/transport.hpp"

#include "irods/private/http_api/globals.hpp"

#include <boost/asio/ssl/host_name_verification.hpp>

#include <stdexcept>
#include <string>

namespace irods::http
{
	transport::transport(boost::asio::io_context& _ctx)
		: io_ctx_{_ctx}
		, did_connect_{false}
	{
	}

	auto transport::connect(std::string_view _host, std::string_view _port) -> void
	{
		auto res{resolve(_host, _port)};
		do_connect(res);
		did_connect_ = true;
	}

	auto transport::is_connected() const noexcept -> bool
	{
		return did_connect_;
	}

	auto transport::communicate(boost::beast::http::request<boost::beast::http::string_body>& _request)
		-> boost::beast::http::response<boost::beast::http::string_body>
	{
		do_write(_request);
		return do_read();
	}

	auto transport::resolve(std::string_view _host, std::string_view _port)
		-> boost::asio::ip::tcp::resolver::results_type
	{
		boost::asio::ip::tcp::resolver tcp_res{io_ctx_};
		return tcp_res.resolve(_host, _port);
	}

	tls_transport::tls_transport(boost::asio::io_context& _ctx, boost::asio::ssl::context& _secure_ctx)
		: transport{_ctx}
		, stream_{_ctx, _secure_ctx}
	{
	}

	tls_transport::~tls_transport()
	{
		if (is_connected()) {
			disconnect();
		}
	}

	auto tls_transport::resolve(std::string_view _host, std::string_view _port)
		-> boost::asio::ip::tcp::resolver::results_type
	{
		set_sni_hostname(_host);
		set_hostname_verification(_host);
		return transport::resolve(_host, _port);
	}

	auto tls_transport::do_connect(boost::asio::ip::tcp::resolver::results_type& _resolved_host) -> void
	{
		boost::beast::get_lowest_layer(stream_).connect(_resolved_host);
		stream_.handshake(boost::asio::ssl::stream_base::client);
	}

	auto tls_transport::do_write(boost::beast::http::request<boost::beast::http::string_body>& _request) -> void
	{
		boost::beast::http::write(stream_, _request);
	}

	auto tls_transport::do_read() -> boost::beast::http::response<boost::beast::http::string_body>
	{
		boost::beast::flat_buffer buffer;
		boost::beast::http::response<boost::beast::http::string_body> res;
		boost::beast::http::read(stream_, buffer, res);

		return res;
	}

	auto tls_transport::disconnect() -> void
	{
		boost::beast::error_code ec;
		stream_.shutdown(ec);
	}

	auto tls_transport::set_sni_hostname(std::string_view _host) -> void
	{
		// Set SNI Hostname (many hosts need this to handshake successfully).
		// The string_view is not guaranteed to be null-terminated, so copy it.
		const std::string host{_host};
		if (!SSL_set_tlsext_host_name(stream_.native_handle(), host.c_str())) {
			boost::beast::error_code ec{static_cast<int>(::ERR_get_error()), boost::asio::error::get_ssl_category()};
			throw boost::beast::system_error{ec};
		}
	}

	auto tls_transport::set_hostname_verification(std::string_view _host) -> void
	{
		// Boost.Asio does not verify that the certificate presented by the peer
		// was issued for the host being connected to. Without this, any certificate
		// that chains to a trusted CA is accepted, which allows an on-path attacker
		// holding a certificate for an unrelated domain to impersonate the OpenID
		// Provider. The verify mode is set explicitly on the stream as well so that
		// the check cannot be silently disabled by a context without verify_peer.
		stream_.set_verify_mode(boost::asio::ssl::verify_peer);
		stream_.set_verify_callback(boost::asio::ssl::host_name_verification{std::string{_host}});
	}

	plain_transport::plain_transport(boost::asio::io_context& _ctx)
		: transport{_ctx}
		, stream_{_ctx}
	{
	}

	plain_transport::~plain_transport()
	{
		if (is_connected()) {
			disconnect();
		}
	}

	auto plain_transport::do_connect(boost::asio::ip::tcp::resolver::results_type& _resolved_host) -> void
	{
		stream_.connect(_resolved_host);
	}

	auto plain_transport::do_write(boost::beast::http::request<boost::beast::http::string_body>& _request) -> void
	{
		boost::beast::http::write(stream_, _request);
	}

	auto plain_transport::do_read() -> boost::beast::http::response<boost::beast::http::string_body>
	{
		boost::beast::flat_buffer buffer;
		boost::beast::http::response<boost::beast::http::string_body> res;
		boost::beast::http::read(stream_, buffer, res);

		return res;
	}

	auto plain_transport::disconnect() -> void
	{
		boost::beast::error_code ec;
		stream_.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
	}

	auto make_secure_context() -> boost::asio::ssl::context
	{
		boost::asio::ssl::context ctx{boost::asio::ssl::context::tlsv12_client};
		const auto config{irods::http::globals::oidc_configuration()};

		if (const auto cert_paths{config.find("tls_certificate_directories")}; cert_paths != std::end(config)) {
			if (cert_paths->empty()) {
				throw std::logic_error{"[tls_certificate_directories] set but no paths were provided."};
			}
			for (const auto& cert_path : *cert_paths) {
				ctx.add_verify_path(cert_path.get_ref<const std::string&>());
			}
		}
		else {
			ctx.set_default_verify_paths();
		}

		ctx.set_verify_mode(boost::asio::ssl::verify_peer);
		return ctx;
	}

	auto transport_factory(const boost::urls::scheme& _scheme, boost::asio::io_context& _ctx)
		-> std::unique_ptr<transport>
	{
		if (_scheme == boost::urls::scheme::http) {
			// Endpoints discovered from the provider (jwks_uri, introspection_endpoint) are
			// subject to the same rule as provider_url itself.
			static const auto allow_insecure =
				irods::http::globals::oidc_configuration().value("allow_insecure_provider_url", false);

			if (!allow_insecure) {
				throw std::invalid_argument{
					"Refusing to use plain http for OpenID Provider endpoint. Set [allow_insecure_provider_url] "
					"to true to override this for non-production use."};
			}

			return std::make_unique<plain_transport>(_ctx);
		}
		if (_scheme == boost::urls::scheme::https) {
			auto secure_context{make_secure_context()};
			return std::make_unique<tls_transport>(_ctx, secure_context);
		}
		throw std::invalid_argument{"Scheme is not a supported."};
	}
} //namespace irods::http
