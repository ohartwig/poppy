<!--
SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
SPDX-License-Identifier: MIT
-->

# koh/poppy

A framework-agnostic PHP server for the
[Personal Agent Protocol](https://personalagentprotocol.org/docs/1.0/spec)
(Poppy), version 1.0: the protocol through which a person's own AI agent works
with a company on their behalf. The agent discovers what the company offers,
identifies itself and a pseudonymous User on every request with a Session
JWT, browses the website and calls its APIs in that Session, and signs in to
the person's account through plain OAuth only when a task needs it — with the
person approving on the company's own page.

This package is the company side. It has no framework dependency and no
global state: it speaks PSR-7, PSR-17, PSR-18 and PSR-20, and leaves storage,
pages and routing to the integration. Integrations exist for
[Sylius](https://github.com/ohartwig/sylius-poppy) and
[TYPO3](https://github.com/ohartwig/typo3-poppy).

## What it covers

| Section of the specification | Here |
|---|---|
| 3 Discovery, 3.2 OAuth server | `PoppyDocument` (`/.well-known/poppy.json`: company-defined `auth.scopes` and `auth.scope_hints`, `auth.disabled`, `web.disabled`, `web.unscoped`, `tasks.endpoint`), `ProtectedResourceMetadata` (RFC 9728, how agents find the issuer), `AuthorizationServerMetadata` (RFC 8414 with `protected_resources`) |
| 3.4 Versions | `ProtocolVersion` — `Poppy-Version` check, `version_unsupported` |
| 4.1 Agent identity | `ClientMetadataResolver`, `ClientAuthenticator` — CIMD, `private_key_jwt` with ES256 and PS384, `aud` pinned to the issuer, loopback redirect URIs |
| 4.2–4.7 OAuth | `DirectSignIn` (PKCE S256, RFC 9207 `iss`, `prompt=consent`), `DeviceAuthorizationEndpoint`, `DeviceVerification`, `TokenEndpoint` (refresh tokens bound to the sign-in's DPoP key, `resource` per RFC 8707), `RevocationEndpoint`, `AccountDisconnector` |
| 5 Sessions | `SessionJwtVerifier` (`poppy-session+jwt` signed by a delegated key, `poppy-delegation+jwt` from `jwks_uri`), `ResourceGuard`, `SessionContext`, `invalid_session` / `session_ended` |
| 6 Web browsing | `BrowserSessions` — one-time code, `__Host-` binding cookie, `{endpoint}/authorize`, `poppy:browser-sign-in` |
| 7 APIs | `ResourceGuard`, `ResourceErrors`, `Challenge` (`WWW-Authenticate`) |
| 9 Task coverage | `TasksEndpoint`, `TaskCoverage`, `Alternative`, `FeedbackEndpoint` |

Not covered: Mediated Sign-In, conversations with a Company Agent (section 8),
Pushed Authorization Requests and the extensions. A company that offers none
of them is conformant; the discovery document only declares what is wired up.

## The checks that matter

- **Issuer binding, both directions.** The domain's protected resource
  metadata names the issuer; the issuer lists `https://{domain}` in
  `protected_resources`. The document builder refuses a domain the issuer
  does not list.
- **Session JWTs, every check, before any claim is used.** Typed
  `poppy-session+jwt`, signed with ES256 only, by the key the delegation in
  `poppy_dlg` vouches for, its `kid` that key's thumbprint; `aud` is exactly
  the issuer; `htm`/`htu` match the request's public URL; `iat` within the
  window; `ath` matches the access token or is absent; `jti` used once. The
  delegation is typed `poppy-delegation+jwt`, signed with ES256 or PS384 by
  the key its `kid` names in the verified `jwks_uri`, from the same
  `client_id`, unexpired and at most 24 hours long. Every failure is
  `invalid_session` (HTTP 400). Checks that need no network run first.
- **PS384.** RSASSA-PSS is verified with phpseclib v3, because ext-openssl
  cannot verify PSS; everything else stays on openssl and sodium. RSA keys are
  2048 to 4096 bits. No `none`, no HMAC.
- **Client assertions addressed to the issuer.** Single-string `aud`, at most
  five minutes, `jti` accepted once; a Session JWT, delegation or DPoP proof
  never passes as one.
- **One account per Session.** A Session is named by `client_id`, `sid` and
  User ID. A token for a second account ends it with `session_ended`.
- **Sign-out takes effect on the next request.** Access tokens and joined
  browsers act for the account only while the refresh token behind them is
  usable.
- **Browser join cannot be forced on a victim.** The code is tied to the
  browser that loaded the page by a `__Host-` `SameSite=Strict` cookie, used
  up by the first submission, and authorized only by the agent's own request,
  which is where the access token travels.
- **Nothing is fetched that should not be.** Client metadata and key sets are
  fetched over HTTPS only, never from non-public addresses, never following
  redirects.
- **No token is stored.** Tokens and codes are random strings; storage sees
  only their SHA-256 hash.

## Usage

```php
use Koh\Poppy\Discovery\Api;
use Koh\Poppy\Discovery\PoppyDocument;
use Koh\Poppy\Discovery\Scope;
use Koh\Poppy\PoppyServer;
use Koh\Poppy\Server\Endpoints;
use Koh\Poppy\Server\Scopes;
use Koh\Poppy\Server\ServerConfiguration;
use Koh\Poppy\Tasks\TaskCoverage;

$configuration = new ServerConfiguration(
    issuer: 'https://shop.example/poppy',
    domains: ['shop.example'],
    endpoints: Endpoints::below('https://shop.example/poppy'),
    scopes: [
        new Scope('orders:read', 'See your orders. Needed to track one', Scope::CHANGES_NONE, true),
        new Scope('orders:write', 'Return items and change orders', Scope::CHANGES_IRREVERSIBLE, true),
        new Scope(Scopes::BROWSER_SIGN_IN, 'Use the website signed in, with the other access you approve'),
    ],
    directSignIn: true,
    deviceSignIn: true,
    deviceScopes: ['orders:read'],
    apis: [Api::openApi('https://shop.example/openapi.json', 'Orders and returns')],
);

$server = new PoppyServer($configuration, $storage, $replayGuard, $clientPolicy, $jsonFetcher, $clock, $responseFactory, $streamFactory);

// GET /.well-known/poppy.json
$document = new PoppyDocument('Example Shop', 'shop.example', $configuration, $configuration->apis,
    browserSessionEndpoint: 'https://shop.example/poppy/browser-session',
    tasksEndpoint: 'https://shop.example/poppy/tasks');

// GET /.well-known/oauth-protected-resource and /.well-known/oauth-authorization-server/poppy
$resource = $server->protectedResourceMetadata('shop.example');
$metadata = $server->metadata();

// POST /poppy/token, /poppy/revoke, /poppy/device_authorization
$response = $server->tokenEndpoint()->handle($request);

// An API endpoint: Poppy-Version, Session header, optional access token
$session = $server->resourceGuard()->authenticate($request, 'https://shop.example/api/orders');
$accountId = $session->requireScopes('orders:read');
// on PoppyError: $server->resourceErrors()->response($error)

// Browser join: GET and POST {endpoint}, POST {endpoint}/authorize
$browser = $server->browserSessions('https://shop.example/poppy/browser-session');

// GET {tasks.endpoint}, POST {feedback.endpoint}
$server->tasksEndpoint(new TaskCoverage(feedbackEndpoint: 'https://shop.example/poppy/feedback'));
```

The integration provides the pages a person sees — sign-in and consent for
Direct Sign-In (always shown, which is what `prompt=consent` asks for), code
entry for Device Sign-In, the account page where Personal Agents are
disconnected — and calls `DirectSignIn`, `DeviceVerification` and
`AccountDisconnector` from them.

### Storage on Doctrine DBAL

`Storage\Dbal\DbalStorage`, `DbalReplayGuard` and `DbalFeedbackSink` implement
the storage ports on DBAL 3.10 or 4 — the DBAL both Sylius and TYPO3 run on.
`PoppySchema::addTo($schema, $prefix)` describes the tables, for a Doctrine
migration or as the source of a TYPO3 `ext_tables.sql`;
`PoppySchema::upgradeSql($connection, $prefix)` returns the statements that
bring an earlier installation up to date, adding tables and columns and
dropping nothing. The single-use
operations are atomic in the database itself: the replay guard on a primary
key, codes and device approvals on the affected-row count of the statement
that takes them. `SymfonyRateLimiter` adapts `symfony/rate-limiter`.

### What the integration must get right

- **Replay guard: atomic, shared.** `claim()` must be one set-if-absent
  operation across every worker. Two operations ("exists?", then "store") let
  two parallel requests both accept the same assertion.
- **Storage: single-use operations.** `consumeAuthorizationCode()`,
  `consumeApprovedDeviceAuthorization()`, `authorizeBrowserJoin()` and
  `submitBrowserJoin()` must each succeed at most once under concurrency.
- **Storage: device transitions are conditional.** A pending device
  authorization is written by the poll and by the User's decision at the same
  time. `recordDevicePoll()`, `approveDeviceAuthorization()` and
  `denyDeviceAuthorization()` must each change only their own fields, and only
  while the record is still pending — never write back a record read earlier.
- **Storage: Sessions start once and keep their account.** `startSession()`
  must return the stored Session when a parallel request started it first, and
  `bindSessionAccount()` must carry the "never switches account" rule in its
  statement (`… WHERE id = ? AND (account_id IS NULL OR account_id = ?)`).
- **Storage: a disconnect withdraws approved sign-ins.**
  `cancelApprovedSignIns()` must remove the agent's authorization codes for
  that account and move its approved device authorizations to denied.
  `AccountDisconnector` calls it before it revokes the refresh tokens, so a
  sign-in the User approved a minute earlier cannot be exchanged afterwards.
- **HTTP client: no redirects, address pinning.** `PublicAddressGuard` checks
  the resolved addresses before the request; the HTTP client resolves again.
  Use a client that refuses private addresses at connect time (Symfony's
  `NoPrivateNetworkHttpClient`, or cURL with `CURLOPT_RESOLVE`) to close that
  gap.
- **Public URLs.** Pass the public URL of an endpoint to the verifiers rather
  than the URL the request arrived at, which behind a TLS-terminating proxy is
  the internal one.
- **Rate limits.** Implement `RateLimiter`, and rate-limit the device code
  entry page per client address: user codes are short by design.
- **Rate limits: per address as well.** The token, revocation and device
  authorization endpoints call `RateLimiter` with the `client_id` the request
  names, before that client is authenticated. Anyone can name another agent's
  `client_id` and use up its allowance, or name a new one with every request
  and never run out. An unauthenticated request can also make the server fetch
  a client metadata document. Put a limit per client address in front of the
  three endpoints.
- **Storage: one table prefix per issuer.** The tables carry no issuer. Two
  Companies that share one prefix accept each other's Sessions and tokens.
  A multisite installation needs one `DbalStorage` prefix, or one database,
  per `ServerConfiguration`.
- **HTTP client: stream the body.** `JsonFetcher` stops reading at 64 KB, which
  only limits memory when the PSR-18 client streams the response. A client
  that buffers has read the whole body by then; give it a size limit of its
  own.
- **Replay guard: not inside a transaction.** `DbalReplayGuard` claims an id
  with an INSERT that is expected to fail when the id exists. On PostgreSQL a
  failed statement aborts the surrounding transaction, so `claim()` must run
  in autocommit.

## Requirements

PHP 8.3 or later with `openssl` and `sodium`, a PSR-18 client and PSR-17
factories.

## Independence

This is an independent implementation, written from the Personal Agent
Protocol specification. It is not affiliated with the authors of the
specification.

## Licence

MIT. See [LICENSE](LICENSE).
