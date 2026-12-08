<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Server\Model\RefreshToken;

/**
 * A refresh token just created: its record, and the value that goes into the
 * response once and is never stored.
 *
 * @internal
 */
final readonly class IssuedRefreshToken
{
    public function __construct(
        public RefreshToken $token,
        #[\SensitiveParameter] public string $value,
    ) {}
}
