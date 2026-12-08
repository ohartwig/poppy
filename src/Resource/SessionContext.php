<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Resource;

use Koh\Poppy\Exception\PoppyError;

/**
 * Who a verified request comes from (Poppy 1.0, section 5): always a known
 * Personal Agent, User and Session; an account and scopes when the request
 * carried a valid access token.
 *
 * `sessionKey` names the Session in storage — the digest of `client_id`, `sid`
 * and User ID. `sid` is the Personal Agent's own Session ID.
 */
final readonly class SessionContext
{
    /** @param list<string> $scopes */
    public function __construct(
        public string $sessionKey,
        public string $sid,
        public string $clientId,
        public string $userId,
        public ?string $agentId,
        public ?string $accountId = null,
        public array $scopes = [],
        public ?string $refreshTokenId = null,
    ) {}

    public function isSignedIn(): bool
    {
        return $this->accountId !== null;
    }

    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }

    /**
     * The account the request may act on with these scopes.
     *
     * @throws PoppyError a 401 challenge without an error code when the request is signed out,
     *                    `insufficient_scope` (403) when the token lacks a scope (section 7)
     */
    public function requireScopes(string ...$scopes): string
    {
        $scopes = array_values($scopes);
        if ($this->accountId === null) {
            throw PoppyError::signInRequired($scopes);
        }

        if (array_diff($scopes, $this->scopes) !== []) {
            throw PoppyError::insufficientScope($scopes);
        }

        return $this->accountId;
    }
}
