<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server\Model;

/**
 * The record behind a refresh token (Poppy 1.0, 4.4): which Personal Agent
 * and account it belongs to, which scopes it may grant, and — when the
 * sign-in carried a DPoP proof — the key every refresh must prove again.
 *
 * Only the SHA-256 hash of the token is stored; the token itself exists only
 * in the response that issued it. The authorization server does not see User
 * IDs in 1.0 (5.4): sign-in is plain OAuth.
 */
final readonly class RefreshToken
{
    /** @param list<string> $scopes */
    public function __construct(
        public string $id,
        public string $hash,
        public string $clientId,
        public string $accountId,
        public array $scopes,
        public \DateTimeImmutable $issuedAt,
        public ?\DateTimeImmutable $expiresAt = null,
        public ?\DateTimeImmutable $revokedAt = null,
        public ?string $jkt = null,
    ) {}

    public function isUsable(\DateTimeImmutable $now): bool
    {
        return $this->revokedAt === null && ($this->expiresAt === null || $now < $this->expiresAt);
    }

    public function revoke(\DateTimeImmutable $at): self
    {
        return new self($this->id, $this->hash, $this->clientId, $this->accountId, $this->scopes, $this->issuedAt, $this->expiresAt, $at, $this->jkt);
    }
}
