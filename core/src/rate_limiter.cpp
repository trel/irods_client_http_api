#include "irods/private/http_api/rate_limiter.hpp"

#include <mutex>
#include <string>
#include <unordered_map>

namespace
{
	struct counter
	{
		std::chrono::steady_clock::time_point window_start;
		int count = 0;
	}; // struct counter

	// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables)
	std::mutex g_mtx;
	irods::http::rate_limiter::limits g_limits;
	std::unordered_map<std::string, counter> g_counters;
	// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

	// Keys are namespaced so that an address and a username can never collide.
	constexpr const char* ip_prefix = "ip:";
	constexpr const char* user_prefix = "user:";

	// Increments the counter for _key, resetting it first if its window has elapsed.
	// Returns the count after the increment. The caller must hold g_mtx.
	auto increment(const std::string& _key, std::chrono::steady_clock::time_point _now) -> int
	{
		auto& c = g_counters[_key];

		if (c.count == 0 || _now - c.window_start >= g_limits.window) {
			c.window_start = _now;
			c.count = 0;
		}

		return ++c.count;
	} // increment

	// Returns the current count for _key, or zero if the window has elapsed.
	// The caller must hold g_mtx.
	auto current(const std::string& _key, std::chrono::steady_clock::time_point _now) -> int
	{
		const auto iter = g_counters.find(_key);

		if (iter == std::end(g_counters) || _now - iter->second.window_start >= g_limits.window) {
			return 0;
		}

		return iter->second.count;
	} // current
} // anonymous namespace

namespace irods::http::rate_limiter
{
	auto configure(const limits& _limits) -> void
	{
		const std::scoped_lock lk{g_mtx};
		g_limits = _limits;
	} // configure

	auto configured_limits() -> limits
	{
		const std::scoped_lock lk{g_mtx};
		return g_limits;
	} // configured_limits

	auto record_attempt(std::string_view _ip) -> bool
	{
		const std::scoped_lock lk{g_mtx};

		if (g_limits.max_attempts_per_ip <= 0) {
			return true;
		}

		const auto count = increment(ip_prefix + std::string{_ip}, std::chrono::steady_clock::now());

		return count <= g_limits.max_attempts_per_ip;
	} // record_attempt

	auto is_user_locked_out(std::string_view _username) -> bool
	{
		const std::scoped_lock lk{g_mtx};

		if (g_limits.max_failed_attempts_per_user <= 0) {
			return false;
		}

		const auto count = current(user_prefix + std::string{_username}, std::chrono::steady_clock::now());

		return count >= g_limits.max_failed_attempts_per_user;
	} // is_user_locked_out

	auto record_failure(std::string_view _username) -> void
	{
		const std::scoped_lock lk{g_mtx};

		if (g_limits.max_failed_attempts_per_user <= 0) {
			return;
		}

		increment(user_prefix + std::string{_username}, std::chrono::steady_clock::now());
	} // record_failure

	auto evict_stale_entries() -> std::size_t
	{
		const std::scoped_lock lk{g_mtx};
		const auto now = std::chrono::steady_clock::now();

		return std::erase_if(
			g_counters, [&now](const auto& _item) { return now - _item.second.window_start >= g_limits.window; });
	} // evict_stale_entries
} // namespace irods::http::rate_limiter
