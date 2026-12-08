<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Client;

use Koh\Poppy\Http\Url;
use Koh\Poppy\Jose\JwkSet;

/**
 * A Personal Agent as its client metadata document describes it (Poppy 1.0,
 * 4.1; OAuth Client ID Metadata Document draft).
 *
 * Only what the server acts on is kept. The name and logo are shown on the
 * sign-in pages, so they are display data from an unauthenticated source and
 * must be escaped like any other input.
 */
final readonly class ClientMetadata
{
    /** @param list<string> $redirectUris */
    public function __construct(
        public string $clientId,
        public ?string $clientName,
        public ?string $logoUri,
        public string $jwksUri,
        public array $redirectUris,
        public JwkSet $keys,
    ) {}

    /**
     * Exact string comparison (4.2, RFC 9700): no normalization, no prefix
     * matching — except that a loopback redirect URI matches with any port
     * (RFC 8252 §7.3), because an app on the User's computer gets whichever
     * port is free.
     */
    public function allowsRedirectUri(string $redirectUri): bool
    {
        if (in_array($redirectUri, $this->redirectUris, true)) {
            return true;
        }

        $requested = Url::loopbackWithoutPort($redirectUri);
        if ($requested === null) {
            return false;
        }
        foreach ($this->redirectUris as $registered) {
            if (Url::loopbackWithoutPort($registered) === $requested) {
                return true;
            }
        }

        return false;
    }

    /** The name to show a User: the declared name, or the client_id's host when there is none. */
    public function displayName(): string
    {
        return $this->clientName ?? (string) Url::host($this->clientId);
    }
}
