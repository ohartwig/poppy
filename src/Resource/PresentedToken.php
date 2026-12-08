<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Resource;

/**
 * An access token as the Authorization header presents it.
 *
 * @internal
 */
final readonly class PresentedToken
{
    public function __construct(
        public string $scheme,
        #[\SensitiveParameter] public string $value,
    ) {}
}
