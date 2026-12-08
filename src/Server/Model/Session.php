<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server\Model;

/**
 * One User's activity at this Company through one Personal Agent (Poppy 1.0,
 * section 5).
 *
 * A Session is named by the `client_id`, `sid` and User ID of its Session
 * JWTs (5.3), so `key` is a digest of exactly those three; the first verified
 * request with a new combination starts it. The Agent ID is fixed when it
 * starts. `accountId` is the account the Session first used: a later request
 * with an access token for another account ends it (5.4), which keeps a
 * cart, a browser cookie or a conversation from following an unintended
 * account change (10.4).
 */
final readonly class Session
{
    public function __construct(
        public string $key,
        public string $clientId,
        public string $sid,
        public string $userId,
        public ?string $agentId,
        public \DateTimeImmutable $createdAt,
        public \DateTimeImmutable $expiresAt,
        public ?string $accountId = null,
        public ?\DateTimeImmutable $endedAt = null,
    ) {}

    public static function keyFor(string $clientId, string $sid, string $userId): string
    {
        return hash('sha256', $clientId . "\x00" . $sid . "\x00" . $userId);
    }

    /** Ended explicitly, or past its lifetime: either way a request for it gets `session_ended` (5.5). */
    public function hasEnded(\DateTimeImmutable $now): bool
    {
        return $this->endedAt !== null || $now >= $this->expiresAt;
    }
}
