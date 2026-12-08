<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Server\Model\AccessToken;
use Koh\Poppy\Server\Model\RefreshToken;
use Koh\Poppy\Server\Model\TokenType;
use Koh\Poppy\Server\Storage\PoppyStorage;
use Psr\Clock\ClockInterface;

/**
 * Creates refresh and access tokens, and the response bodies that carry them
 * (Poppy 1.0, 4.4, 4.5 and 4.7).
 *
 * @internal
 */
final readonly class TokenIssuer
{
    public function __construct(
        private ServerConfiguration $configuration,
        private PoppyStorage $storage,
        private ClockInterface $clock,
    ) {}

    /** @param list<string> $scopes */
    public function refreshToken(string $clientId, string $accountId, array $scopes, ?string $jkt): IssuedRefreshToken
    {
        $now = $this->clock->now();
        $value = Secrets::token('prt_');
        $ttl = $this->configuration->refreshTokenTtl;
        $token = new RefreshToken(
            Secrets::id('rt_'),
            Secrets::hash($value),
            $clientId,
            $accountId,
            $scopes,
            $now,
            $ttl !== null ? $now->modify('+' . $ttl . ' seconds') : null,
            null,
            $jkt,
        );
        $this->storage->saveRefreshToken($token);

        return new IssuedRefreshToken($token, $value);
    }

    /**
     * Issues an access token under a refresh token and returns the token
     * response (4.7). `scope` is always included: RFC 6749 §5.1 makes it
     * optional only when it equals the request, and saying it costs nothing.
     *
     * @param list<string> $scopes the scopes this token carries, at most the refresh token's
     *
     * @return array<string, mixed>
     */
    public function tokenResponse(RefreshToken $refreshToken, TokenType $type, ?string $jkt, ?string $resource, array $scopes, ?IssuedRefreshToken $issued = null): array
    {
        $now = $this->clock->now();
        $ttl = $this->configuration->accessTokenTtl;
        $value = Secrets::token('pat_');

        $this->storage->saveAccessToken(new AccessToken(
            Secrets::hash($value),
            $refreshToken->clientId,
            $refreshToken->accountId,
            $refreshToken->id,
            $type,
            $type === TokenType::DPoP ? $jkt : null,
            $resource,
            $scopes,
            $now,
            $now->modify('+' . $ttl . ' seconds'),
        ));

        $response = [
            'access_token' => $value,
            'token_type' => $type->value,
            'expires_in' => $ttl,
            'scope' => Scopes::format($scopes),
        ];
        if ($issued !== null) {
            $response['refresh_token'] = $issued->value;
        }

        return $response;
    }
}
