<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Server\Model\RefreshToken;
use Koh\Poppy\Server\Storage\PoppyStorage;
use Psr\Clock\ClockInterface;

/**
 * Revokes refresh tokens: when a Personal Agent revokes one, and when the
 * User disconnects it in their account settings (Poppy 1.0, 4.6 and 5.5).
 *
 * Both end the same way — the token is revoked, the access tokens issued
 * under it stop working, and a browser joined with it stops acting for the
 * account — so the account pages of the integrations call this instead of
 * touching storage themselves.
 */
final readonly class AccountDisconnector
{
    public function __construct(
        private PoppyStorage $storage,
        private ClockInterface $clock,
    ) {}

    public function revoke(RefreshToken $token): void
    {
        $this->storage->saveRefreshToken($token->revoke($this->clock->now()));
    }

    /**
     * The Personal Agents connected to an account: one entry per client_id,
     * with the refresh tokens that are still usable.
     *
     * @return array<string, list<RefreshToken>>
     */
    public function connections(string $accountId): array
    {
        $now = $this->clock->now();
        $connections = [];
        foreach ($this->storage->findRefreshTokensForAccount($accountId) as $token) {
            if ($token->isUsable($now)) {
                $connections[$token->clientId][] = $token;
            }
        }

        return $connections;
    }

    /**
     * Disconnects one Personal Agent from an account: every token it holds
     * for it, and every sign-in the User approved for it that it has not
     * exchanged yet. Those go first, so that none of them becomes a new token
     * while the existing ones are being revoked.
     */
    public function disconnect(string $accountId, string $clientId): void
    {
        $this->storage->cancelApprovedSignIns($accountId, $clientId);

        foreach ($this->connections($accountId)[$clientId] ?? [] as $token) {
            $this->revoke($token);
        }
    }
}
