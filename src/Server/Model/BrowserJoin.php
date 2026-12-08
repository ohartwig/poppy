<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server\Model;

/**
 * One browser join (Poppy 1.0, section 6), from the page that hands out the
 * one-time code to the cookie that ties the browser to the Session.
 *
 * - Step 1 stores the code's hash and the hash of the binding cookie set with
 *   the page.
 * - Step 2 records which Session — and, signed in, which account, scopes and
 *   refresh token — authorized the code.
 * - Step 3 marks the code submitted, whatever the outcome, and on success the
 *   record becomes the browser's tie to the Session until `expiresAt`.
 *
 * `refreshTokenId` is how the cookie stops acting for the account at sign-out:
 * the website asks for the account on every request, and gets it only while
 * that refresh token is usable.
 */
final readonly class BrowserJoin
{
    /** @param list<string> $scopes */
    public function __construct(
        public string $id,
        public string $codeHash,
        public string $bindingHash,
        public \DateTimeImmutable $createdAt,
        public \DateTimeImmutable $codeExpiresAt,
        public \DateTimeImmutable $expiresAt,
        public ?string $sessionKey = null,
        public ?string $accountId = null,
        public ?string $refreshTokenId = null,
        public array $scopes = [],
        public ?\DateTimeImmutable $authorizedAt = null,
        public ?\DateTimeImmutable $submittedAt = null,
    ) {}

    public function isSignedIn(): bool
    {
        return $this->accountId !== null && $this->refreshTokenId !== null;
    }
}
