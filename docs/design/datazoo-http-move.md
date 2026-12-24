# Moving quack-oauth to datazoo-http

Status: design; packages 0 to 6 of section 11 are done. "Today" means commit 18ee564, which has the SIGPIPE patch.

quack-oauth has its own small HTTP client and its own token requests. This document says what they do today, what replaces them, and
what a user will notice. `datazoo-http` is the C++ library for HTTP and OAuth2 that our extensions share.

**Why.** When a server drops a TLS connection while a request is being sent, OpenSSL raises SIGPIPE and the DuckDB process ends.
`sigpipe_guard.hpp` patches this in the extension. The library sends on a thread that blocks the signal, so the patch is replaced by
the move. The move also gives every request a time limit, Ctrl-C, `Retry-After`, a log entry and a reason in its error.

**How facts are marked.** Everything was read in the code. [M] marks the two facts that were measured, both with the `openssl` command
line tool and not with this extension. Section 11 lists what was not checked.

## 1. The parts afterwards

```text
 login, refresh, device login, acquire      check_token, authorize_sql, diagnose,    server-callback mode
 (SQL, client side)                         AuthenticateQuackOauthSession            (connects, prefetch, own /quack)
        |                                            |                                      |
        |  Tokens: grants, single flight             |  IHttpClient (interface stays)       |
        +-----------------------+--------------------+--------------------------------------+
                                |
                 Send(caller, request): rules for repeats, deadline, access check, log
                                |
              datazoo::http (Exchange, ConnectionPool, HttplibTransport), datazoo::oauth2 (grants, TokenStore)
```

One thin product layer and no second HTTP client. `Send()` has no socket, pool, retry loop or timer of its own.

`IHttpClient` stays because the validators are pure code that Catch2 tests with fakes. Its answer changes from "a response or nothing"
to "a response, or the reason why there is none".

**The caller.** A request comes from one of two kinds of code, and `Send()` is told which:

| Caller | Stops when | Access check | Log |
|---|---|---|---|
| `QueryCaller(ClientContext &)` | query interrupted, query time-out, deadline | `enable_external_access` | logger of the query |
| `HostCaller(DatabaseInstance &, deadline)` | deadline, `QuackOauthHost::Stop` | question 1 | logger of the database |

| Today | Afterwards |
|---|---|
| `http_client_duckdb.cpp`: `DuckdbHttpClient`, `ParseUrl` | replaced by `Send()` and the library's URL parser |
| `retry_http_client.*`, `DeadlineHttpClient` | deleted: `Exchange` with a policy and a deadline |
| `sigpipe_guard.hpp` and its test | deleted; `test/security/test_broken_tls.py` stays and must pass |
| `token_endpoint.cpp` | `ClientCredentialsGrant`, `RefreshGrant` |
| `device_code.cpp` | the device request and the reading of poll answers stay; polls go through `RequestToken` |
| `UnlockingHttpClient` | stays, around the whole exchange with its repeats |
| `SingleFlightJwksClient` | stays in server-callback mode (section 6); `check_token` got its own, `key_fetches.*` |
| `NoNetworkHttpClient`, `jwks_cache.*`, all verification code | unchanged |
| `SendToSelf` with its own httplib client | `Send()` with settings of its own (section 6) |

JWKS, introspection, tokeninfo and the GitHub check stay in this repository. No other extension checks tokens.

Pool and transports live as long as the process and are replaced in a forked child.

## 2. Every place that sends a request

"Read": may be sent again. "Once": never sent again if the site may have seen it.

| Call | Request | Runs on | Kind |
|---|---|---|---|
| signing keys, `validator.cpp:225` (refresh) and `:481` (unknown key) | GET `jwks_uri` | query thread, or a quack request thread, or the host's thread for a prefetch | read |
| `introspect.cpp:99` | POST, Basic | query thread | read: RFC 7662 changes nothing |
| `tokeninfo.cpp:56` | POST, token in the body (`access_token=`) | query thread | read |
| `github_check.cpp:132` | POST, Basic, token in the JSON body | query thread | read |
| `token_endpoint.cpp:97` client credentials | POST | query thread | read: at worst a second token |
| `token_endpoint.cpp:131` refresh | POST | query thread | **once** |
| `device_code.cpp:127` device request | POST | query thread | read: at worst a code that nobody uses |
| `device_code.cpp:150` poll | POST | query thread | special, section 5 |
| `diagnose.cpp:186` probe | GET `jwks_uri` or endpoint | **while binding** | read |
| `quack_oauth_host.cpp:356` `SendToSelf` | POST `/quack` to the host's own listener | thread that calls `Start`, sweeper, cleanup worker | **once** |

`quack_oauth_acquire` calls the flows in the same process and has no request of its own. `quack_oauth_logout` sends nothing.

There is no discovery: no code reads `/.well-known/openid-configuration`, and `jku` or `x5u` of a token are not used. Addresses come
from the secret, a provider preset, or the C++ host's configuration, never from a token.

The telemetry library sends with an httplib client of its own. It is shared by all extensions and not part of this move (section 9).

## 3. What the code relies on today, and afterwards

| Subject | Today | Afterwards |
|---|---|---|
| Redirects | not followed; a 3xx is an answer that is not 200, so the check fails | the same |
| Proxies | not used, `HTTPS_PROXY` has no effect | the same (question 6) |
| Repeats | one, for every request, after a broken connection or any 5xx (`retry_http_client.cpp:20-47`); 429 is not repeated | see section 4 |
| Pauses | 1 s, in server-callback mode 200 ms; `Retry-After` ignored | the same; `Retry-After` obeyed if the deadline allows it, else a failure at once |
| Time-outs | connect 5 s, 10 s without progress; **no limit for the whole**, except in server-callback mode (`jwks_wait_ms`, 5 s) | the same two, and a limit for each call: 20 s with repeats |
| Ctrl-C | no effect until the server answers, and none during pauses | ends requests and pauses at once, except a refresh that was sent |
| Connections | a new one for each request | a pool, idle for up to 3 min. Not for `SendToSelf` |
| Largest answer | httplib's 100 MiB | 1 MiB |
| Compression | not asked for | `identity` |
| TLS | verification on; the system's store; httplib reads `SSL_CERT_FILE` and `SSL_CERT_DIR` through OpenSSL | the same store; this extension reads `SSL_CERT_FILE` itself, `SSL_CERT_DIR` see section 9 |
| Basic login | `client_id:client_secret` as they are, not percent-encoded | the same bytes (question 5) |
| URL encoding | the URL as configured. DuckDB 1.5.6 has httplib 0.27, which may rebuild the query | sent byte for byte on both lines |
| URL parsing | own parser; `https://[::1]/x` without a port is misread, `:443abc` is taken as 443 | the library's; a bad address is an error at the first use. The check at `CREATE SECRET` stays |
| `User-Agent` | httplib's | `quack-oauth/<version>` |
| Log | nothing in DuckDB's HTTP log | one entry per try, without headers and without the values of the query |
| Errors | "did not return a valid response" | the same text plus the reason: refused, time-out, certificate, HTTP status |
| `enable_external_access` | no effect | section 7 |
| Fork | nothing to inherit | the child starts with empty pools |
| Ranges, uploads, large files | none | none |
| WebAssembly | these files are not compiled | the same; the library's transport is not linked there |

## 4. Checking tokens

**Rule: a request that fails never lets anybody in.** Every outcome below ends as "refused", and none is stored as a decision:
no connection, certificate not trusted, time-out, 3xx, 4xx, 5xx, an answer above 1 MiB, an answer cut short, an answer that is not
the expected JSON. This is so today; the move adds a test for each line, for each of the four modes and for server-callback mode.

Two outcomes are not an answer about the token and become an error of the statement, not `false`:

- the query was interrupted: `InterruptException`;
- `enable_external_access = false` and a request is needed: `PermissionException`.

For `AuthenticateQuackOauthSession` an exception also removes the old principal, as `docs/SESSION_ISOLATION.md` promises.

**Identity provider down.** Keys that are cached go on working without a request. Tokens signed with an unknown key are refused.
Introspection, tokeninfo and GitHub refuse new tokens; decisions already made last at most 30 s. Unchanged.

**Repeats.** `Repeat::SAFE`, one repeat, the pauses of today.

**`at_once`.** The library makes all requests of one login to a site wait when the site answers 429. That is right for a scan and wrong
here: one client that sends bad tokens would delay the logins of everybody. Checks therefore use the library's `at_once`, which neither
waits for nor reports to the shared governor. Their number is bounded by what exists already: the fetch budget of the key cache, the
minimum time per key, and the single flight.

**Locks.** The database-wide lock of `check_token` is released during the request and its pauses (`check_token_function.cpp:297-331`,
`:448-453`), and so is the issuer lock in server-callback mode (`server_callback.cpp:525-561`). This must stay: `Exchange::Run` is
called inside `UnlockingHttpClient::Get`, so that no code path sends or sleeps with the lock held. A test with a silent endpoint and a
second session checks it.

**One fetch for many sessions.** In server-callback mode sessions that need the same keys wait for one fetch. In `check_token` the second
one is refused with `jwks_throttled` although its token is good (`validator.cpp:471-477`): the budget is one fetch in 2 s for all
addresses of a database (`jwks_cache.cpp:212-224`). Afterwards it waits for the running fetch, as in server-callback mode, up to its own
deadline. A fetch that others wait for is not ended by Ctrl-C of the session that started it; that session itself stops waiting.
For this the fetch belongs to a `HostCaller` with a deadline.

**The clock.** `Exchange` measures with a steady clock. The validators keep their wall clock and its tests.

**Tokens in addresses and texts.** Tokeninfo sends the token in the body, not in the URL. An
address of the configuration may have a query all the same. The library removes query values from log entries and the product
layer does the same for error texts. The body, the `Authorization` header and the answer are never put into a text. Tokens of users are
not kept in a redactor that lives as long as the process: each request has its own.

## 5. Every place that gets a token

| Login | Afterwards | Must stay byte for byte |
|---|---|---|
| `quack_oauth_login` | `ClientCredentialsGrant` | Basic login, `scope` as today |
| `quack_oauth_refresh` | `RefreshGrant`; sent again only if the site cannot have seen it | `client_id` also in the body; `scope` sent; a public client without a secret |
| `quack_oauth_device_login` | device request through `Send()`, polls through `RequestToken` | the grant type of RFC 8628, no `scope` in polls |
| `quack_oauth_acquire` | the three above | order: cached token, refresh, client credentials, device |

The secret stays the place where tokens are stored. `TokenStore` adds two things: one refresh at a time for each login, and the memory of
refresh tokens that were used up. The explicit functions always ask the site; `quack_oauth_logout` also makes the store forget.

**Refresh is sent once.** Many sites give out a new refresh token with every use and treat a second use of the old one as theft, which
ends the login. Today it is sent again after a lost answer or a 5xx. Afterwards only if the site cannot have seen it, for instance
because the connection was refused.

**Storing.** `PersistTokenFields` (`secret_accessor.cpp:57`) writes a copy of the secret that was read before the request. Afterwards it
reads the secret again and changes the token fields only. If the secret now has another client, endpoint or user, nothing is written and
the error says so. If storing fails after a refresh token was replaced, the error says that the login must be repeated.

**Device login.** A poll that got no answer, or a 5xx, does not end the login: RFC 8628 (3.5) says to wait longer and go on. The answers
`authorization_pending` and `slow_down` are read before the status is judged, as some sites send them with 428 or 429. A pause is at
most 60 s and ends with Ctrl-C, and so does the whole login when `expires_in` is over. The texts that the site sends for the terminal
lose their control characters.

**Token answers.** The library is stricter: `token_type`, if present, must be `Bearer`; no field twice; `https`, or `http` to this
computer. A site that violates this worked before and gives an error afterwards.

**Decided while it was built.**

- *Bytes.* The polls percent-encode the colons of their grant type, as in the example of RFC 8628; a form means the same with and
  without. Token requests say `Accept: application/json`, not `*/*`; the device request still says `*/*`. Everything else is as before.
- *Where tokens are stored.* A statement of its own reads and writes the secret in a new transaction, so it sees the newest version, and
  an interrupt after the answer does not lose the tokens. In a transaction of the user, and for a secret that only this query can see,
  it is the query's transaction. If another session changed the secret meanwhile, nothing is written: DuckDB 2.0.1 writes the file of a
  persistent secret before it notices the conflict.
- *What a refresh token was exchanged for* stays in memory (`Exchanges` in `oauth_tokens.cpp`), up to 256 exchanges and until the process ends or
  logs out. So a rollback, a full disk or a secret created again with the old refresh token never leads to a second use.
- *Refused or lost.* `acquire` does not send such a refresh token again; `quack_oauth_refresh` does, because the user asks for just that.
  502 and 504 count as lost: a gateway sends them for a site that may have acted. Any other 5xx without tokens leaves the login as it is.
- *`acquire` after a refused refresh token* also tries the device login, if there are no client credentials: the order of the table.
- *A device login without a refresh token* erases the old one, which may be another user's. A client credentials login keeps it, as before.

## 6. Requests without a query

- **Fetching keys in server-callback mode.** `Authenticate` runs in a scalar function that quack calls, so it has a context, but the
  request serves everybody who waits. `VerifyBearerToken` and `PrefetchJwks` are called from C++ threads and have none. All of them
  use `HostCaller` with the deadline of the connect or the prefetch. `QuackOauthServerState` has no reference to the database today and
  gets one, for the logger. The host must stop before the database closes, which is already so. `Stop` ends the running fetch
  and waits until it has ended, before it stops quack.
- **Why not `KeyFetches` there, too.** Its fetch runs on a thread of its own and survives the session that started it, which matters
  when a user presses Ctrl-C. A connect has no Ctrl-C, only a deadline. The existing single flight per issuer does the same with no
  thread that `Stop` must join, the prefetch needs the answer itself to count its keys, and a change would not make the code smaller.
- **Reasons.** Why the keys could not be fetched goes to the audit, `VerifyBearerToken` and `PrefetchJwks`. The client reads the text of
  GW-A015 only: it may be anybody, and the reason names addresses and options of the host.
- **`SendToSelf`.** It has no context and must never need one: it ends sessions whose queries are being cancelled. `Repeat::NEVER`,
  because the next tick repeats it, and two repeat loops would multiply; `at_once`; a new connection for each message; time-outs as today
  (5 s, and `self_message_timeout_s` for the answer). The body carries session ids and is never logged. The thread that sends is started
  by the library, so no host lock may be held around it; today none is.

**Its certificate check** failed for some operators before package 4; a test showed it. With `tls` and `ssl_cert_file` it trusted exactly that file and expected
the certificate to name the address it connects to, `127.0.0.1` if the server listens on `0.0.0.0` (`quack_oauth_host.cpp:365-378`,
`:501`). A certificate for a DNS name does not [M], and a file with a server certificate but without its authority is not trusted [M].
Then `Start` failed. Now the peer's certificate must be the first one in `ssl_cert_file` (section 9, change 2). This is stricter and works
for every certificate. The file is read once at `Start`, as quack does, so replacing it later disturbs nothing.

**Threads.** A host has many request threads, and the library starts one more for each request. That is short-lived
and only for requests, not for tokens checked with cached keys.

## 7. `enable_external_access = false`

Decided for all extensions: this setting blocks every request, tokens and logins included. Today it blocks nothing here.

| What | Afterwards |
|---|---|
| login, refresh, device login, `acquire` when it needs a token | refused before anything is sent |
| `check_token`, `authorize_sql`, `AuthenticateQuackOauthSession` when a request is needed | refused; with cached keys they work |
| `quack_oauth_diagnose` | no request; the row says "external access is off" |
| server-callback mode: signing keys | refused, unless the C++ host allowed it for addresses that it fixed before serving (decided, question 1) |
| `SendToSelf` | allowed: the process talks to its own listener, no data leaves it |

## 8. What a user notices

| Subject | Before | After |
|---|---|---|
| Identity provider drops a TLS connection | released versions: the process can end | an ordinary error |
| `enable_external_access = false` | requests are sent | **breaking:** refused |
| Ctrl-C | waits; a device login cannot be stopped | ends at once. Only a refresh that is on its way is waited for (at most its time limit), as its answer holds the new token |
| Endpoint that sends one byte at a time | the statement hangs | ends after 20 s |
| Lost answer of a refresh | sent again, can end the login | an error that says what happened |
| Two sessions refresh one secret | both send the same refresh token | one request, both get the result |
| Second session during the first key fetch | a good token refused | waits for the keys |
| Network trouble during a device login | the login is over | goes on until the code expires |
| 429 with `Retry-After` | an error | one repeat after the pause if it is short, else an error with the time |
| Error texts | "did not return a valid response" | the same and the reason |
| Token without `expires_in` | counts as expired; each `acquire` asks for a new one | the library's default: valid for 30 min |
| `acquire` with a refresh token that the site refuses | fails for ever | tries client credentials, if the secret has them, else the device login, else says to log in again |
| `EXPLAIN` or `PREPARE` of `quack_oauth_diagnose()` | sends a request | does not; the request runs with the query |
| `quack_oauth_introspect_cache_s` | has no effect, always 30 s | question 4 |
| DuckDB's HTTP log | empty | one entry per try, redacted |
| Identity provider with TLS 1.0 or 1.1 | depends on OpenSSL | refused |

## 9. Library changes needed

1. **Requests without a query.** A form of the log helper and of the access check for a `DatabaseInstance`. Small. Needed.
2. **The exact certificate.** A setting of the transport: accept the peer only if its certificate is this one, instead of authority and
   name. Small, with tests. Needed for `SendToSelf`.
3. **Device code grant** (request, poll, `slow_down`) in `oauth2`. Not needed; worthwhile when a second extension wants it.
4. **`SSL_CERT_DIR`**: a directory of authorities in the transport's settings. Not needed; without it, it is a listed change.
5. **Telemetry** has its own client, with the same SIGPIPE danger, and is not bound by `enable_external_access`. A task of its own.

## 10. The known bugs of the other moves

| # | Subject | Here |
|---|---|---|
| 1 | bind data written by `CREATE INDEX`, `ADD PRIMARY KEY` | not applicable: no scan has columns that can be indexed |
| 2 | a `ClientContext` kept longer than its connection | not there. Server-callback threads must not get one (section 6) |
| 3 | clean-up cancelled by the interrupted query | not there: `SendToSelf` has no query. Keep it so |
| 4 | several steps that end half way | **there**: the token is fetched and storing it fails, `refresh_function.cpp:49-67`, `secret_accessor.cpp:57-69` |
| 5 | a request sent twice, or reported as failed | **there**: refresh and polls, `retry_http_client.cpp:20-47` with `refresh_function.cpp:49`, `device_login_function.cpp:63` |
| 6 | the library's limit of 64 MiB | not applicable; 1 MiB is set |
| 7 | a governor per login, also for token requests | would come with the move; `at_once` for checks (section 4) |
| 8 | an interrupted write that does not say what arrived | not applicable, except the refresh: its error says that the token may be used up |
| 9 | secrets that follow a redirect or reach a log | not there. An address of the configuration may carry a key in its query, so the library's redaction is needed |
| 10 | a refused token that stays in use | **there**: `acquire_flow.cpp:42-46` |
| 11 | pauses without `Retry-After` | **there**: `retry_http_client.cpp:20-47`, `server_callback.cpp:476-495` |
| 12 | clean-up that waits for the governor | would come with the move; `at_once` for `SendToSelf` |
| 13 | early answer to a large upload | not applicable |
| 14 | a mutex held during a request | not there: `check_token_function.cpp:297-331`, `server_callback.cpp:525-561` |
| 15 | query options encoded twice | not there: addresses are sent as configured |

Also found, and fixed by the move: a request while binding, so that `EXPLAIN` sends it (`diagnose.cpp:72-192`); a poll without an answer ends a device login (`device_code.cpp:150`); no single flight for refreshes
(`refresh_function.cpp`); no limit for a whole request (`check_token_function.cpp:444`); a secret replaced during a login is
overwritten (`secret_accessor.cpp:59`); `quack_oauth_introspect_cache_s` is never read (`settings.cpp:139`, `quack_oauth_state.cpp:14`);
`redirect_listener_port` of the secret is never read (`secrets.cpp:169`).

## 11. Order of work, risks, open points

Each package starts with a failing test, ends with all suites green on DuckDB 2.0.1 and 1.5.6, and is one or more commits.

| # | Package | Size |
|---|---|---|
| 0 | Library changes 1 and 2 | small |
| 1 | Submodule, zlib, build on both lines, also `test/host`; `duckdb-compat` as a target. Guards for targets that exist already, as a host links several of our extensions | small, but the likeliest to cost time (Windows, static host) |
| 2 | `Send()`, `HostCaller`, `QueryCaller`, `IHttpClient` with reasons; `check_token` and `diagnose` on it; old client and retry class deleted | large, about 600 lines and tests |
| 3 | Single flight for `check_token`, the failure table of section 4 | medium |
| 4 | Server-callback mode: key fetches and prefetch with a deadline, `SendToSelf`. `sigpipe_guard.hpp` goes with the old client, after 5 and 6 | medium; the most delicate |
| 5 | Login, refresh, `acquire`, logout, storing | medium |
| 6 | Device login | small |
| 7 | `enable_external_access`, settings, documentation, changelog | small |

**Risks**

- The bytes of token requests change and a site refuses them. The existing Catch2 tests of request bodies are kept, and written first
  for what they do not cover.
- `SendToSelf` fails: `Start` refuses to serve, and ended sessions stay. The host suite covers it without TLS; TLS tests are added.
- Two copies of the library in one process (several extensions): its symbols must stay hidden in the loadable file. Checked by loading
  two of them into one DuckDB.
- A pooled connection that the site has closed: the library notices and repeats only what may be repeated.

**Asynchronous I/O on DuckDB 2.0** would help little: checks are scalar functions with one small request. A later, separate step could
check the opaque tokens of one chunk in parallel, and renew signing keys in the background before a session needs them.

**Questions.** Question 1 was decided by the owner; for 2 to 6 the recommendation is taken.

1. *Server-callback mode with `enable_external_access = false`.* The gateway host turns the setting off before `Start`, and
   `test_host_starts_with_external_access_off` requires that logins work then. Blocking the key fetch would lock everybody out.
   **Decided 2026-12-24:** the setting binds what SQL can trigger. Addresses that the C++ host fixed before serving stay allowed, through an
   option of the host's configuration with a name and a comment, off by default, not reachable from SQL, and listed in the changelog.
   It is `QuackOauthServerConfig::allow_key_fetch_without_external_access`.
2. *Limit for a whole call*: 20 s for checks and logins? Recommendation: yes, and no setting until somebody needs one.
3. *Token without `expires_in`*: 30 min, or ask again each time as today? Recommendation: 30 min; the function's result says the time.
4. *`quack_oauth_introspect_cache_s`*: make it work or remove it? Recommendation: make it work, from 0 to 300 s.
5. *Percent-encoding in Basic logins* (RFC 6749 wants it): Recommendation: keep today's bytes; ids and secrets with special characters
   get an option when a site needs it.
6. *Proxies*: Recommendation: not in this move. The library can use one; DuckDB's `http_proxy` setting is a later step for all
   extensions.

**Not checked.** Nothing was built or run, except the two `openssl` commands: a server certificate alone in the trust file, and a
certificate without the address it is used for. Whether the library's copy of httplib and the one of the signed quack release live
together in the static host. Windows and macOS. The size of the loadable file.

**Tests against real services**, run by the maintainer: Keycloak (all grants, introspection, key rotation; local, part of CI), Microsoft
Entra ID (client credentials, refresh, keys), Google (tokeninfo, device login), Okta (Basic login), a GitHub App (token check, device
login, refresh), and the gateway host with quack, with and without TLS on the listener.
