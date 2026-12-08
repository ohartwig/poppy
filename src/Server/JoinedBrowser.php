<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

/**
 * A browser joined to a Session (Poppy 1.0, section 6), as the website sees
 * it on one request: which Personal Agent, User and Session its requests
 * belong to, and — after a signed-in join, while the sign-in lasts — which
 * account and scopes it acts with.
 *
 * `joinId` is what the integration's own Session cookie carries, under a MAC
 * (BrowserCookie).
 */
final readonly class JoinedBrowser
{
    /** @param list<string> $scopes */
    public function __construct(
        public string $joinId,
        public string $sessionKey,
        public string $clientId,
        public string $userId,
        public ?string $accountId,
        public array $scopes,
        public \DateTimeImmutable $expiresAt,
    ) {}

    public function isSignedIn(): bool
    {
        return $this->accountId !== null;
    }

    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }
}
