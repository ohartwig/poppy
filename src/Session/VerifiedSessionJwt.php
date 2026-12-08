<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Session;

use Koh\Poppy\Client\ClientMetadata;

/**
 * The claims of a Session JWT that passed every check of Poppy 1.0, 5.2 and
 * 5.3, up to the Session lookup. Only these may be used to attribute a
 * request to a Personal Agent, User or Session.
 */
final readonly class VerifiedSessionJwt
{
    public function __construct(
        public ClientMetadata $client,
        public string $sid,
        public string $userId,
        public ?string $agentId,
    ) {}

    public function clientId(): string
    {
        return $this->client->clientId;
    }
}
