<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Client\AuthenticatedClient;
use Koh\Poppy\Client\ClientAuthenticator;
use Koh\Poppy\Dpop\DpopVerifier;
use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Server\Model\DeviceStatus;
use Koh\Poppy\Server\Model\TokenType;
use Koh\Poppy\Server\Storage\PoppyStorage;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The token endpoint (Poppy 1.0, 4.2–4.5 and 4.7): plain OAuth, with the
 * Personal Agent authenticated by a client assertion on every request. It
 * knows nothing of Sessions — a Session is signed in on each request that
 * carries an access token (5.4).
 *
 * - `authorization_code` finishes Direct Sign-In and returns a refresh token;
 * - `urn:ietf:params:oauth:grant-type:device_code` finishes Device Sign-In;
 * - `refresh_token` gets a further access token, for at most the refresh
 *   token's scopes.
 *
 * Access tokens are DPoP-bound, except a token for a service that does not
 * accept DPoP, which is a Bearer token valid only there (4.5). A sign-in that
 * carried a DPoP proof binds its refresh token to that key: every refresh
 * must prove the same key, so a copied refresh token is useless without it
 * (4.4).
 */
final readonly class TokenEndpoint
{
    public const GRANT_DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';

    /** RFC 8628 §3.5: each slow_down adds five seconds to the interval. */
    private const SLOW_DOWN_STEP = 5;

    public function __construct(
        private ServerConfiguration $configuration,
        private PoppyStorage $storage,
        private ClientAuthenticator $clients,
        private DpopVerifier $dpop,
        private TokenIssuer $issuer,
        private JsonResponder $responder,
        private ClockInterface $clock,
        private RateLimiter $rateLimiter = new NoRateLimit(),
    ) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        try {
            $body = $this->process($request);
        } catch (PoppyError $error) {
            return $this->responder->error($error);
        }

        $nonce = $this->dpop->nextNonce();

        return $this->responder->json($body, 200, $nonce !== null ? ['DPoP-Nonce' => $nonce] : []);
    }

    /** @return array<string, mixed> */
    private function process(ServerRequestInterface $request): array
    {
        if ($request->getMethod() !== 'POST') {
            throw PoppyError::invalidRequest('The token endpoint accepts POST only.');
        }

        $parameters = FormParameters::from($request);

        $retryAfter = $this->rateLimiter->hit('token', is_string($parameters['client_id'] ?? null) ? $parameters['client_id'] : 'unidentified');
        if ($retryAfter !== null) {
            throw PoppyError::rateLimited($retryAfter);
        }

        $client = $this->clients->authenticate($parameters);

        [$type, $resource] = $this->tokenTarget($parameters);
        // A proof is required for a DPoP token, and checked whenever one is
        // sent: its key binds the refresh token even when the access token
        // itself is a Bearer token for a service without DPoP.
        $jkt = $type === TokenType::DPoP || $request->hasHeader('DPoP')
            ? $this->dpop->verify($request, $this->configuration->endpoints->token, rejectReplays: true)->jkt
            : null;

        return match ($parameters['grant_type'] ?? null) {
            'authorization_code' => $this->authorizationCode($client, $parameters, $type, $jkt, $resource),
            self::GRANT_DEVICE_CODE => $this->deviceCode($client, $parameters, $type, $jkt, $resource),
            'refresh_token' => $this->refreshToken($client, $parameters, $type, $jkt, $resource),
            default => throw PoppyError::unsupportedGrantType(),
        };
    }

    /**
     * The token type and resource a request asks for (4.5). Without
     * `resource`, or with one that names a domain of this Company, the token
     * is the default DPoP token for every service that has no resource of its
     * own. Otherwise `resource` must name a listed API; one that does not
     * accept DPoP gets a Bearer token.
     *
     * @param array<string, mixed> $parameters
     *
     * @return array{TokenType, ?string}
     */
    private function tokenTarget(array $parameters): array
    {
        $resource = $parameters['resource'] ?? null;
        if ($resource === null) {
            return [TokenType::DPoP, null];
        }
        if (!is_string($resource)) {
            throw PoppyError::invalidTarget('resource must be a single URL');
        }
        if (in_array($resource, $this->configuration->domainResources(), true)) {
            return [TokenType::DPoP, null];
        }

        $api = $this->configuration->apiForResource($resource);
        if ($api === null) {
            throw PoppyError::invalidTarget('resource names no service of this Company');
        }

        return [$api->dpop ? TokenType::DPoP : TokenType::Bearer, $resource];
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function authorizationCode(AuthenticatedClient $client, array $parameters, TokenType $type, ?string $jkt, ?string $resource): array
    {
        $code = $parameters['code'] ?? null;
        $redirectUri = $parameters['redirect_uri'] ?? null;
        $verifier = $parameters['code_verifier'] ?? null;
        if (!is_string($code)) {
            throw PoppyError::invalidGrant('code is missing');
        }
        if (!is_string($redirectUri) || !is_string($verifier)) {
            throw PoppyError::invalidRequest('redirect_uri and code_verifier are required');
        }

        $record = $this->storage->consumeAuthorizationCode(Secrets::hash($code));
        if ($record === null
            || $this->clock->now() >= $record->expiresAt
            || !hash_equals($record->clientId, $client->clientId())
            || $record->redirectUri !== $redirectUri
            || !Pkce::verify($verifier, $record->codeChallenge)) {
            throw PoppyError::invalidGrant('The code is unknown, expired, already used, or does not match this request.');
        }

        return $this->signIn($client, $record->accountId, $record->scopes, $type, $jkt, $resource);
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function deviceCode(AuthenticatedClient $client, array $parameters, TokenType $type, ?string $jkt, ?string $resource): array
    {
        $deviceCode = $parameters['device_code'] ?? null;
        if (!is_string($deviceCode)) {
            throw PoppyError::invalidGrant('device_code is missing');
        }

        $hash = Secrets::hash($deviceCode);
        $authorization = $this->storage->findDeviceAuthorization($hash);
        if ($authorization === null || !hash_equals($authorization->clientId, $client->clientId())) {
            throw PoppyError::invalidGrant('The device code is unknown.');
        }

        $now = $this->clock->now();
        if ($authorization->isExpired($now)) {
            throw PoppyError::expiredToken();
        }

        switch ($authorization->status) {
            case DeviceStatus::Denied:
                throw PoppyError::accessDenied();
            case DeviceStatus::Consumed:
                throw PoppyError::invalidGrant('The device code was already used.');
            case DeviceStatus::Pending:
                $tooSoon = $authorization->lastPolledAt !== null
                    && $now->getTimestamp() - $authorization->lastPolledAt->getTimestamp() < $authorization->interval;
                $interval = $authorization->interval + ($tooSoon ? self::SLOW_DOWN_STEP : 0);
                // Only the poll's own columns, and only while still pending: the
                // record read above may be stale by now, and saving it whole
                // would undo an approval given in between.
                $this->storage->recordDevicePoll($hash, $now, $interval);

                throw $tooSoon ? PoppyError::slowDown() : PoppyError::authorizationPending();
            case DeviceStatus::Approved:
                break;
        }

        $approved = $this->storage->consumeApprovedDeviceAuthorization($hash);
        if ($approved === null || $approved->accountId === null) {
            throw PoppyError::invalidGrant('The device code was already used.');
        }

        return $this->signIn($client, $approved->accountId, $approved->grantedScopes, $type, $jkt, $resource);
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function refreshToken(AuthenticatedClient $client, array $parameters, TokenType $type, ?string $jkt, ?string $resource): array
    {
        $value = $parameters['refresh_token'] ?? null;
        if (!is_string($value)) {
            throw PoppyError::invalidGrant('refresh_token is missing');
        }

        $token = $this->storage->findRefreshTokenByHash(Secrets::hash($value));
        if ($token === null || !$token->isUsable($this->clock->now()) || !hash_equals($token->clientId, $client->clientId())) {
            throw PoppyError::invalidGrant('The refresh token is unknown, expired or revoked.');
        }
        if ($token->jkt !== null && ($jkt === null || !hash_equals($token->jkt, $jkt))) {
            throw PoppyError::invalidGrant('Refresh with a proof from the DPoP key this refresh token was issued with.');
        }

        $scopes = Scopes::parse($parameters['scope'] ?? null, $token->scopes, required: false);
        if ($scopes === []) {
            $scopes = $token->scopes;
        }

        return $this->issuer->tokenResponse($token, $type, $jkt, $resource, $scopes);
    }

    /**
     * Finishes Direct or Device Sign-In: a new refresh token for the scopes
     * the User approved, and the first access token under it.
     *
     * @param list<string> $scopes
     *
     * @return array<string, mixed>
     */
    private function signIn(AuthenticatedClient $client, string $accountId, array $scopes, TokenType $type, ?string $jkt, ?string $resource): array
    {
        $issued = $this->issuer->refreshToken($client->clientId(), $accountId, $scopes, $jkt);

        return $this->issuer->tokenResponse($issued->token, $type, $jkt, $resource, $scopes, $issued);
    }
}
