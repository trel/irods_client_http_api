# Security Sweep: iRODS HTTP API

Date: 2026-10-30
Branch: `securitysweep`
Scope: all C++ sources under `core/`, `endpoints/`, `plugins/`, build/CI configuration, Dockerfiles, and documentation. No code was changed; this document only records findings.

## How to read this document

The HTTP API is a reverse proxy in front of an iRODS zone. It holds a `rodsadmin` credential, authenticates HTTP clients (Basic auth or OpenID Connect), and then uses `rc_switch_user` on pooled admin connections to act as the authenticated user. iRODS itself enforces authorization on every operation. This sweep therefore concentrates on the places where the HTTP API adds its own trust decisions: token issuance and validation, connection and ticket handling, resource lifecycle, input parsing, and the trust relationship with the OpenID provider.

Severity is an estimate of impact combined with how easy the issue is to trigger from the network.

| ID | Severity | Title |
|----|----------|-------|
| H-1 | High | Unauthenticated remote crash via copy-paste iterator checks plus free `anonymous` token |
| H-2 | High | No TLS hostname verification when talking to the OpenID provider |
| M-1 | Medium | `/authenticate` has no rate limiting; anonymous tokens can be minted without bound |
| M-2 | Medium | Token validation performs blocking network calls on HTTP request threads; JWKS is fetched once and never refreshed |
| M-3 | Medium | Parallel-write handles: no owner binding, no expiry, and a use-after-free race between `write` and `parallel_write_shutdown` |
| M-4 | Medium | Large reads open an unbounded number of dedicated iRODS connections |
| M-5 | Medium | Credentials, bearer tokens, and token claims are written to logs at debug level |
| M-6 | Medium | Insecure-by-default transport configuration between the HTTP API and iRODS / the OpenID provider |
| L-1 | Low | ID tokens are accepted as access tokens under local validation; no scope check |
| L-2 | Low | Silent truncation of long logical paths and other fixed-size inputs |
| L-3 | Low | User input interpolated into GenQuery strings without escaping |
| L-4 | Low | Basic-auth decoding ignores decode errors and silently caps credentials at 128 bytes |
| L-5 | Low | No token revocation or logout; tokens survive password changes |
| L-6 | Low | Tickets are passed in GET query strings |
| L-7 | Low | Undefined behavior in `list_rule_engines` when the server returns no plugin list |
| L-8 | Low | `/info` discloses zone name, build SHA, and limits without authentication |
| L-9 | Low | Streaming-write early return leaves an unread request body on the connection |
| L-10 | Low | OIDC user-mapping plugins trust whichever claim the administrator picks |
| L-11 | Low | Ticket from the request is not applied to the dedicated connection used for large reads |
| L-12 | Low | Shared `anonymous` identity on pooled connections |
| I-1 | Info | Build hardening and CI supply-chain notes |
| I-2 | Info | Untracked working files and test fixtures in the tree |

---

## High

### H-1. Unauthenticated remote crash: three handlers dereference an end iterator, and `anonymous` tokens require no credential

**Locations**

- `endpoints/data_objects/src/main.cpp:2541-2551` (`op_truncate`): declares `size_iter` but checks `lpath_iter`, then calls `std::stoll(size_iter->second)`.
- `endpoints/query/src/main.cpp:454-463` (`op_add_specific_query`): declares `sql_iter` but checks `name_iter`, then uses `sql_iter->second.c_str()`.
- `endpoints/physical_quotas/src/main.cpp:221-228` (`op_set_group_quota`): declares `max_bytes_iter` but checks `group_iter`, then calls `std::stoll(max_bytes_iter->second)`.
- `endpoints/authentication/src/main.cpp:117-136`: a request with Basic credentials `anonymous:` (empty password) is issued a bearer token with no check against iRODS at all.

**What happens**

In all three handlers the "missing parameter" guard tests the wrong iterator. When the client omits the real parameter (`size`, `sql`, or `maximum-bytes`), the code dereferences `std::unordered_map::end()`. With libstdc++ that is a null pointer dereference and the process dies with SIGSEGV. The dereference happens before `irods::get_connection()` is called, so no iRODS round-trip and no valid iRODS account are needed.

Because the `anonymous` path in `/authenticate` hands out a token unconditionally (the comment says errors will surface later at `rc_switch_user`), an attacker with network access to the HTTP API can:

1. `POST /authenticate` with `Authorization: Basic YW5vbnltb3VzOg==` and receive a token.
2. `POST /data-objects` with `op=truncate&lpath=/x` and no `size`, using that token.

The server crashes. Repeating this keeps the service down for every user. The same works via `/query op=add_specific_query` without `sql` and `/physical-quotas op=set_group_quota` without `maximum-bytes`.

**Impact**

Full denial of service of the HTTP API with no credentials. If the zone does not define an `anonymous` user, the crash still occurs because the crash precedes any iRODS call.

**Recommendation**

Fix the three iterator checks, and consider adding a compile-time or test-time guard (for example `_GLIBCXX_ASSERTIONS` in debug builds, plus a unit/integration test that calls every operation with each required parameter removed). Separately, reconsider issuing anonymous tokens without confirming the `anonymous` account exists, or at least treat the anonymous path like any other for rate limiting (see M-1).

---

### H-2. Outbound TLS to the OpenID provider does not verify the hostname

**Location**: `core/src/transport.cpp:133-152` (`make_secure_context`), `core/src/transport.cpp:86-93` (`set_sni_hostname`).

**What happens**

The TLS context sets `verify_peer` and loads a trust store, but it never installs a hostname check (`boost::asio::ssl::host_name_verification` / `SSL_set1_host`). SNI is set, which affects which certificate the server presents but does not validate it. Boost.Asio does not verify hostnames by default. As a result any certificate that chains to a trusted CA is accepted, regardless of which host it was issued for.

This transport is used for every security-critical call to the identity provider:

- discovery (`load_oidc_configuration`, `core/src/main.cpp:855-867`),
- JWKS download (`fetch_jwks_from_openid_provider`, `core/src/openid.cpp:191-228`),
- token introspection, which also carries the `client_secret` in a Basic header (`hit_introspection_endpoint`, `core/src/openid.cpp:54-92`).

**Impact**

An attacker positioned between the HTTP API and the OpenID provider (DNS poisoning, BGP, compromised network segment, hostile Wi-Fi in a lab deployment) who holds any publicly trusted certificate for a domain they control can:

- serve a forged JWKS and thereafter sign JWTs for any claim set, which the user-mapping plugin turns into any iRODS user including `rodsadmin`s, or
- answer introspection requests with `{"active": true, ...}` for arbitrary tokens, and
- capture the `client_secret`.

This is a complete authentication bypass for OIDC deployments, gated only on network position.

**Recommendation**

Install a hostname verifier on the SSL stream for the URL's host before the handshake, and verify the `issuer` returned by discovery equals the configured `provider_url` as OpenID Connect Discovery requires. Consider rejecting `http://` provider URLs outright (see M-6).

---

## Medium

### M-1. No rate limiting on `/authenticate`; anonymous tokens can be minted without bound

**Location**: `endpoints/authentication/src/main.cpp:86-262`, `core/src/process_stash.cpp:37-41`.

**What happens**

- Every Basic-auth attempt is forwarded to iRODS via `rc_check_auth_credentials` on a pooled `rodsadmin` connection. There is no per-IP or per-user throttling, lockout, or back-off. iRODS native authentication has no lockout either, so online password guessing is limited only by bandwidth and the connection pool.
- Each successful authentication, including the credential-free `anonymous` path, inserts an entry into an in-memory map that is only cleaned up when the token expires (default 3600 seconds). An unauthenticated client can therefore grow process memory by issuing many anonymous authentications per second for an hour.
- Authentication attempts hold pooled connections, so a flood also starves legitimate requests of connections.

**Impact**

Online brute force of iRODS passwords through the API, and memory / connection-pool exhaustion by unauthenticated clients.

**Recommendation**

Add rate limiting (or document that a reverse proxy must enforce it), cap the number of outstanding tokens per identity or in total, and consider reusing an existing unexpired anonymous token rather than creating a new one per request.

---

### M-2. Token validation performs synchronous network calls on request-handler threads; JWKS is cached forever

**Locations**: `core/src/common.cpp:294-396` (`resolve_client_identity`), `core/src/openid.cpp:54-92` and `:191-228`, `core/src/openid.cpp:515`.

**What happens**

`resolve_client_identity` runs on the Boost.Asio request threads (default `threads: 3`) before work is handed to the background pool. In OIDC mode it performs blocking HTTP calls:

- With `introspection`, every single request makes a synchronous round-trip to the provider with no caching. Three slow or stalled introspection responses block all three request threads and the whole server stops accepting work. It also lets any client amplify load onto the identity provider.
- With `local_validation`, the JWKS is fetched once into a function-local `static` and never refreshed. Key rotation at the provider causes all logins to fail until the HTTP API is restarted, and a compromised key cannot be rotated out without a restart. The first fetch is also a blocking call on a request thread.

**Impact**

Availability: trivial to stall the service through the identity provider path. Operational security: no key rotation support.

**Recommendation**

Move provider calls to the background pool or make them asynchronous, add a short-lived introspection cache keyed by token hash, and refresh JWKS on a timer and on unknown `kid`.

---

### M-3. Parallel-write handle lifecycle: no ownership binding, no expiry, and a write/shutdown race

**Locations**: `endpoints/data_objects/src/main.cpp:186-214` (context and globals), `:1069-1132` and `:3268-3332` (write via handle), `:1390-1404` (capacity check), `:1586-1622` (shutdown).

**What happens**

1. **No owner binding.** A parallel-write handle is a UUID stored in a global map with no record of which authenticated user created it. Any authenticated user who presents the handle can write into the stream or shut it down. The UUID is unguessable, but handles appear in debug logs and in client-side tooling, and nothing prevents reuse by a different token.
2. **No expiry.** Each stream holds a dedicated iRODS connection authenticated with the `rodsadmin` proxy. A client that calls `parallel_write_init` and never calls `parallel_write_shutdown` leaks those connections until the process restarts. The global cap (`max_number_of_parallel_write_streams`, default 15) is then exhausted and parallel writes are denied for everyone. There is no per-user quota.
3. **Use-after-free race.** `op_write` finds the context under a shared lock, releases the lock, and then uses raw pointers into the context (`out_ptr`) for the rest of the asynchronous write. `op_parallel_write_shutdown` takes the exclusive lock, closes the streams, and erases the map entry, destroying the `parallel_write_stream` objects. A concurrent write still holding `out_ptr` then operates on freed memory. Shutdown does not consult the `in_use` flags.
4. **`stream-index` bypasses `in_use`.** When a client supplies `stream-index`, the handler takes `streams.at(index)` without marking it in use, so two concurrent requests can drive the same `odstream` and iRODS connection from two threads.
5. **TOCTOU on the capacity counter.** `g_active_parallel_write_streams` is read and then incremented separately, so concurrent inits can exceed the configured maximum.

**Impact**

Memory-safety issue (3, 4) reachable by any authenticated user, leading at minimum to a crash of the whole service. Resource exhaustion (2) by any authenticated user. Cross-user interference (1) if a handle leaks.

**Recommendation**

Record the owning identity in `parallel_write_context` and check it; add an idle timeout that closes abandoned handles; hold a `shared_ptr` to the stream for the lifetime of a write and make shutdown wait for or reject in-use streams; respect `in_use` for explicit `stream-index`; use `fetch_add` with a check-and-rollback for the counter.

---

### M-4. Large reads open an unbounded number of dedicated iRODS connections

**Location**: `endpoints/data_objects/src/main.cpp:793-936`.

**What happens**

When the requested byte count exceeds `max_number_of_bytes_per_read_operation` (default 1 MiB), `op_read` creates a brand-new iRODS connection authenticated as the `rodsadmin` proxy. Unlike parallel writes, there is no cap on how many of these may exist. Each one corresponds to an iRODS agent process on the server.

**Impact**

Any authenticated user can issue many concurrent large reads (or open them and read slowly) and exhaust agent slots, file descriptors, or memory on the iRODS server, affecting all iRODS clients rather than only the HTTP API.

**Recommendation**

Bound concurrent dedicated read connections globally and per user, and apply the request timeout to the streaming read loop.

---

### M-5. Credentials, bearer tokens, and token claims are logged at debug level

**Locations**

- `core/src/session.cpp:114-116`: every request header, including `Authorization`, is logged.
- `core/src/common.cpp:309,319`: the raw `Authorization` value and the extracted bearer token.
- `endpoints/authentication/src/main.cpp:62,98`: the Basic-auth value (base64 of `user:password`).
- `plugins/user_mapping/src/user_claim.cpp:87,92` and `plugins/user_mapping/src/local_file.cpp:157,162`: the full decoded token claim set.
- `endpoints/data_objects/src/main.cpp:1070-1074,3269-3273`: parallel-write handles.

**What happens**

All of this is at `debug`, which is a supported `log_level` value in the configuration schema. Operators commonly raise log level to debug while troubleshooting production incidents. Logs are frequently shipped to central systems with broader access than the API host.

**Impact**

Password and session-token disclosure to anyone with log access; replay of bearer tokens for their remaining lifetime.

**Recommendation**

Redact `Authorization` values and tokens in all log statements (log a hash prefix at most), and avoid logging full claim sets.

---

### M-6. Insecure-by-default transport configuration

**Locations**: `core/src/main.cpp:547-556` (config template), `core/src/main.cpp:761-763` (defaults when `tls` is absent), `core/src/main.cpp:234-237` (schema allows any URI), `core/src/transport.cpp:157`.

**What happens**

- The generated template and the fallback defaults set `client_server_policy` to `CS_NEG_REFUSE`, so the HTTP API talks to iRODS in cleartext unless the operator changes it. All data object contents, catalog results, obfuscated password material (`rc_check_auth_credentials`, `set_password`), and tickets then cross the network unencrypted.
- The default `verify_server` is `cert`, which validates the chain but not the hostname; `hostname` is the strict setting.
- `provider_url` is validated only as a URI, and `transport_factory` happily speaks plain HTTP to the identity provider, sending `client_secret` and user access tokens in cleartext.
- The README notes TLS termination must be done by a reverse proxy, but nothing in the service enforces or warns about this; `host` defaults to `0.0.0.0`.

**Impact**

Deployments that follow the template without further hardening expose credentials and data on the network between components.

**Recommendation**

Default the template to `CS_NEG_REQUIRE` and `verify_server: hostname`, reject or loudly warn on `http://` provider URLs, and log a startup warning when the API listens on a non-loopback address without a documented TLS front end.

---

## Low

### L-1. ID tokens are accepted as access tokens under local validation; `scope` is not checked

**Location**: `core/src/openid.cpp:524-532`, `:579-586`.

Local validation accepts `typ` values `at+jwt`, `application/at+jwt`, and `jwt`. An ID token issued by the same provider to the same `client_id` has `typ: JWT`, `aud: <client_id>`, and the correct `iss`, so it verifies successfully. ID tokens are meant for the relying party's front end and are routinely exposed to browsers and logs, which is why RFC 9068 defines the distinct `at+jwt` type. There is also no check of `scope` or `azp`. The issuer/audience/signature/expiry checks themselves are correct, and `alg: none` and `crit` are rejected properly.

### L-2. Silent truncation of long logical paths and other fixed-size inputs

**Locations**: `core/include/irods/private/http_api/common.hpp:213-218` (`strncpy_null_terminated`), used at `endpoints/data_objects/src/main.cpp:1672,1755,2076,2186,2631,2717,2872,2880`; `.copy()` at `:1975,2548` and `endpoints/collections/src/main.cpp:336`; `CheckAuthCredentialsInput` at `endpoints/authentication/src/main.cpp:190-191`; `SwitchUserInput` at `core/src/common.cpp:628-629`.

Paths longer than `MAX_NAME_LEN - 1` and user/zone names longer than `NAME_LEN - 1` are cut without error, so the operation is applied to a different name than the client asked for. Handlers that go through the filesystem library first (`is_data_object`, `throw_if_path_length_exceeds_limit`) reject long paths, but `remove`, `replicate`, `trim`, `register`, `calculate_checksum`, `verify_checksum`, `truncate`, and `modify_replica` do not. A front-end application that validates a path prefix/suffix and then passes it through could be confused. Also note `decode()` accepts `%00`, producing embedded NULs that C APIs truncate at.

### L-3. User input interpolated into GenQuery strings without escaping

**Locations**: `endpoints/resources/src/main.cpp:568-575,616,624-625`; `endpoints/physical_quotas/src/main.cpp:112-117,127-131`.

Resource and group names are formatted directly into `where RESC_NAME = '{}'` / `QUOTA_USER_NAME = '{}'`. GenQuery is parsed server-side and bound into SQL, so this is not SQL injection, but a single quote lets a caller alter the GenQuery condition (for example to widen a quota lookup). iRODS still applies its own access control to the rows returned, so impact is limited to data the user could query anyway. iRODS provides `single_quotes_to_hex` for this purpose.

### L-4. Basic-auth decoding ignores decode errors and caps credentials at 128 bytes

**Location**: `endpoints/authentication/src/main.cpp:58-84`.

The return code of `base64_decode` is logged and discarded. On buffer overflow the function stops writing without updating `size`, so the code builds a `string_view` over a 128-byte buffer containing partially decoded data followed by zeros. Invalid base64 is processed the same way. The result is a confusing failure mode for long passphrases and a possibility of authenticating against a truncated password rather than rejecting the request. Not a memory-safety issue.

### L-5. No token revocation or logout; tokens survive password changes

There is no endpoint to invalidate a bearer token. A token remains valid for the configured timeout (default 3600 s) even if the user's iRODS password is changed or the user is removed (removal fails later at `rc_switch_user`, but password change does not). A stolen token cannot be cut short by the victim.

### L-6. Tickets are passed in GET query strings

**Locations**: `endpoints/data_objects/src/main.cpp:712`, `:1935`; `endpoints/collections/src/main.cpp:139,227`; documented in `API.md:683,902`.

`read`, `stat`, and `list` accept `ticket=` in the URL. Query strings are recorded by reverse proxies, access logs, and browser history. Tickets are bearer capabilities for data objects and should travel in a header or body.

### L-7. Undefined behavior in `list_rule_engines` when no plugin list is returned

**Location**: `endpoints/rules/src/main.cpp:325-334`.

If `rcExecMyRule` returns success but `rError` is null or empty, `plugin_instances` is empty and the code calls `erase(begin())` and `pop_back()` on an empty vector, which is undefined behavior and typically a crash. Reachable by any authenticated user; depends on iRODS server behavior.

### L-8. `/info` discloses zone name, build SHA, and limits without authentication

**Location**: `endpoints/information/src/main.cpp:40-48`.

Unauthenticated callers learn the API version, exact git SHA, iRODS zone name, body-size limits, and whether OIDC is enabled. This aids fingerprinting. The iRODS server version is correctly gated behind authentication.

### L-9. Streaming-write early return leaves an unread body on the connection

**Location**: `core/src/session.cpp:129-137`, `endpoints/data_objects/src/main.cpp:3233-3250`.

For the header-driven streaming write, the session dispatches after reading only the headers. If `op_write_streaming` fails early (bad token, missing header), it sends a response and the session then constructs a fresh parser and reads the next request from the same socket, where the unread upload body still sits. The body bytes are then parsed as a new HTTP request. Connections are not shared between clients, so this is a self-inflicted desync rather than cross-client request smuggling, but it is fragile and should drain or close the connection on early failure.

### L-10. OIDC user-mapping plugins trust whichever claim the administrator selects

**Locations**: `plugins/user_mapping/src/user_claim.cpp:48-59`, `plugins/user_mapping/src/local_file.cpp:92-129`.

The `user_claim` plugin maps a configured claim (optionally through a regex) straight to an iRODS username, including `rodsadmin` accounts. If the chosen claim is user-editable at the provider (`preferred_username`, `name`, or `email` without `email_verified`), a provider user can select their own iRODS identity. The `local_file` plugin compares attributes by exact JSON equality, which is sound, but reloads whenever the file's mtime changes, so the mapping file's permissions are security-relevant. This is a documentation and defaults concern rather than a code bug; the README should state that only immutable identifiers such as `sub` should be used.

### L-11. Ticket is not applied to the dedicated connection used for large reads

**Location**: `endpoints/data_objects/src/main.cpp:712-722` versus `:842-870`.

The ticket is enabled on the pooled connection, but reads larger than the buffer size open a separate dedicated connection where the ticket is never enabled. Ticket-based reads above 1 MiB fail. Functional rather than exploitable, but it indicates ticket handling has two code paths that can drift.

### L-12. Shared `anonymous` identity on pooled connections

`rc_switch_user` is documented to disable tickets on the connection (see `/usr/include/irods/switch_user.h:25`), which protects user A's request from a ticket enabled during user B's earlier request on the same pooled connection. All anonymous clients share the single `anonymous` identity, so if the iRODS server short-circuits a switch to the same user, a ticket enabled by one anonymous client could remain active for the next anonymous client on that connection. Worth verifying against the deployed iRODS version; an explicit "disable ticket" after each ticket-using operation would remove the dependency.

---

## Informational

### I-1. Build hardening and CI supply chain

- `CMakeLists.txt` enables `-Wall -Wextra -Wpedantic` and optional ASan/UBSan, but does not explicitly set `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`/`-pie`, or full RELRO. Whether these are active depends on the toolchain defaults of the iRODS-externals clang.
- GitHub workflows pin `actions/checkout@v4` by tag rather than commit SHA. Workflows run only on `push`/`pull_request` with no secrets, so exposure is limited.
- Third-party library versions are pinned to iRODS externals (jwt-cpp 0.6.99.1, nlohmann json 3.10.4, spdlog 1.9.2, fmt 8.1.1, jsoncons 0.178.0). These should be tracked for upstream advisories as part of release checks.
- `irods_runner.Dockerfile` creates and switches to a dedicated unprivileged user, which is good.

### I-2. Untracked working files and test fixtures

- `0001-476-*.patch`, `FIX_PLAN_ISSUE_476*.md`, `ISSUE_476_ROOT_CAUSE.md`, and `irods_filesystem_fix.cpp` are untracked working files in the tree. Not a security issue, but they should not be committed accidentally.
- `test/keycloak/example-realm-export.json` contains realm signing/HMAC key material for a local test realm. The client secret is masked. Fine for a disposable test realm; it must never be imported into a shared Keycloak.
- `test/config.py` contains `rods/rods` test credentials. Expected for an integration-test harness.

---

## Things checked that look correct

- Bearer tokens are 122-bit random UUIDs from Boost's OS-backed generator; expiry is enforced both at use and by the eviction timer.
- JWT local validation enforces issuer, audience, signature, `exp`/`nbf`/`iat` (jwt-cpp defaults), rejects `alg: none`, `crit`, JWE, and nested JWTs. HMAC algorithms are only enabled when an explicit `access_token_secret` is configured, which prevents RSA-public-key-as-HMAC-secret confusion.
- Introspection validation requires `active: true` and checks `nbf`, `aud`, and `iss` when present, with a configurable strict-`aud` mode.
- `client_id:client_secret` is form-encoded before base64 for HTTP Basic, as RFC 6749 §2.3.1 requires.
- Authorization is delegated to iRODS through `rc_switch_user` on a `rodsadmin` proxy; the proxy stays `rodsadmin` while the client identity changes, which is the documented model. iRODS checks both proxy and client privilege for admin operations.
- Request body size and read timeout are configurable and applied; HTTP method and `op` dispatch is strict; only `application/x-www-form-urlencoded` and `multipart/form-data` bodies are accepted.
- The multipart parser was reviewed for infinite loops and out-of-bounds reads; malformed inputs terminate or throw `std::out_of_range`, which is caught and converted to a 500.
- Authentication uses bearer tokens rather than cookies, so CSRF does not apply, and no CORS headers are emitted.
- Errors returned to clients carry iRODS error codes and `client_display_what()` only; generic `std::exception` text is logged but not returned.

---

## Suggested priority order

1. H-1: fix the three iterator checks (one-line changes each) and add a regression test for missing parameters.
2. H-2: add hostname verification to `tls_transport`.
3. M-3: bind parallel-write handles to their owner and fix the write/shutdown lifetime.
4. M-5: redact credentials and tokens from logs.
5. M-1, M-2, M-4: rate limiting, asynchronous/caching token validation with JWKS refresh, and a cap on dedicated read connections.
6. M-6 and L-10: harden the configuration template and document safe OIDC claim choices.
7. Remaining lows as time permits.
