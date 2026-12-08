<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Resource;

use Koh\Poppy\Exception\PoppyError;

/**
 * The WWW-Authenticate header for a refused API request (Poppy 1.0,
 * section 7; RFC 9449 §7.1, RFC 6750 §3, RFC 9728 §5.1).
 *
 * There is a challenge for each scheme the resource accepts — DPoP when it
 * verifies proofs, Bearer when it takes Bearer tokens — each pointing at its
 * protected resource metadata when there is one, so an MCP client that knows
 * nothing of Poppy still finds its way to the authorization server. A request
 * that needs the account and carries no token gets a challenge without an
 * error code, naming the scopes it needs.
 */
final class Challenge
{
    /**
     * @param list<string> $dpopAlgorithms the algorithms the DPoP verifier accepts
     * @param bool         $dpop           whether DPoP is accepted here
     * @param bool         $bearer         whether Bearer is accepted here
     */
    public static function header(PoppyError $error, array $dpopAlgorithms, bool $dpop = true, bool $bearer = false, ?string $resourceMetadata = null): string
    {
        $parameters = [];
        if ($error->hasCode()) {
            $parameters[] = 'error="' . self::quote($error->error) . '"';
            $parameters[] = 'error_description="' . self::quote($error->getMessage()) . '"';
        }
        if (isset($error->extra['scope'])) {
            $parameters[] = 'scope="' . self::quote($error->extra['scope']) . '"';
        }
        if ($resourceMetadata !== null) {
            $parameters[] = 'resource_metadata="' . self::quote($resourceMetadata) . '"';
        }

        $challenges = [];
        if ($dpop) {
            $challenges[] = 'DPoP ' . implode(', ', [...$parameters, 'algs="' . implode(' ', $dpopAlgorithms) . '"']);
        }
        if ($bearer) {
            $challenges[] = rtrim('Bearer ' . implode(', ', $parameters));
        }

        return implode(', ', $challenges);
    }

    private static function quote(string $value): string
    {
        // RFC 9110 quoted-string; descriptions are fixed text, but stay safe if that changes.
        return addcslashes(preg_replace('/[^\x20-\x7e]/', '', $value) ?? '', '"\\');
    }
}
