#ifndef IRODS_HTTP_API_RATE_LIMITER_HPP
#define IRODS_HTTP_API_RATE_LIMITER_HPP

/// \file

#include <chrono>
#include <string_view>

/// Defines a small fixed-window counter used to throttle authentication attempts.
///
/// Two independent limits are enforced:
///
/// - the number of authentication attempts accepted from a single client address, and
/// - the number of failed authentication attempts tolerated for a single username.
///
/// Both limits are evaluated over the same window. A limit of zero disables that limit.
///
/// All functions are thread-safe.
namespace irods::http::rate_limiter
{
	struct limits
	{
		int max_attempts_per_ip = 0;
		int max_failed_attempts_per_user = 0;
		std::chrono::seconds window{60};
	}; // struct limits

	/// Replaces the active limits. Existing counters are kept.
	auto configure(const limits& _limits) -> void;

	/// Returns the active limits.
	auto configured_limits() -> limits;

	/// Records an authentication attempt from \p _ip.
	///
	/// \returns \p true if the attempt may proceed, \p false if \p _ip has exceeded its limit.
	auto record_attempt(std::string_view _ip) -> bool;

	/// Returns \p true if \p _username has accumulated too many failures within the window.
	auto is_user_locked_out(std::string_view _username) -> bool;

	/// Records a failed authentication attempt for \p _username.
	auto record_failure(std::string_view _username) -> void;

	/// Removes counters whose window has elapsed. Intended to be called periodically.
	///
	/// \returns The number of counters removed.
	auto evict_stale_entries() -> std::size_t;
} // namespace irods::http::rate_limiter

#endif // IRODS_HTTP_API_RATE_LIMITER_HPP
