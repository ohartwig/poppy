<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server\Model;

/**
 * The record behind an access token (Poppy 1.0, 4.5).
 *
 * A DPoP token carries the thumbprint of the key it is bound to. A Bearer
 * token exists only for a service that does not accept DPoP, such as an MCP
 * server built for ordinary MCP clients, and carries that service's resource;
 * it is accepted nowhere else. `resource` null is the default token, valid at
 * every service that has no resource of its own.
 *
 * An access token knows nothing of Sessions: a Session is signed in on each
 * request that carries one (5.4). It remembers the refresh token it was
 * issued under, so revoking that refresh token takes effect on the next
 * request (RFC 7009 §2.1).
 */
final readonly class AccessToken
{
    /** @param list<string> $scopes */
    public function __construct(
        public string $hash,
        public string $clientId,
        public string $accountId,
        public string $refreshTokenId,
        public TokenType $type,
        public ?string $jkt,
        public ?string $resource,
        public array $scopes,
        public \DateTimeImmutable $issuedAt,
        public \DateTimeImmutable $expiresAt,
    ) {}

    public function isExpired(\DateTimeImmutable $now): bool
    {
        return $now >= $this->expiresAt;
    }
}
