<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Exception\PoppyError;

/**
 * Scope strings (Poppy 1.0, 4.7).
 *
 * Each Company defines its own scopes, usually the OAuth scopes it already
 * has. The protocol defines one, `poppy:browser-sign-in`, which lets the
 * Personal Agent sign its browser in to the Company's website (section 6).
 */
final class Scopes
{
    public const BROWSER_SIGN_IN = 'poppy:browser-sign-in';

    /** RFC 6749 §3.3 scope-token: %x21 / %x23-5B / %x5D-7E. */
    private const TOKEN = '/^[\x21\x23-\x5B\x5D-\x7E]+$/D';

    /**
     * Parses a space-separated scope string. Missing, unknown and malformed
     * scopes are `invalid_scope` (4.7), never silently dropped: a Personal
     * Agent that asked for something it cannot get must learn it now, not at
     * the first refused call.
     *
     * @param list<string> $allowed
     *
     * @return list<string>
     *
     * @throws PoppyError invalid_scope
     */
    public static function parse(mixed $value, array $allowed, bool $required = true): array
    {
        if ($value === null || $value === '') {
            if ($required) {
                throw PoppyError::invalidScope('scope is required');
            }

            return [];
        }
        if (!is_string($value)) {
            throw PoppyError::invalidScope('scope must be a space-separated string');
        }

        $scopes = [];
        foreach (explode(' ', $value) as $scope) {
            if (!self::isValid($scope)) {
                throw PoppyError::invalidScope('scope is malformed');
            }
            if (!in_array($scope, $allowed, true)) {
                throw PoppyError::invalidScope('scope is unknown or not available here');
            }
            $scopes[$scope] = true;
        }

        return array_keys($scopes);
    }

    /** @param list<string> $scopes */
    public static function format(array $scopes): string
    {
        return implode(' ', $scopes);
    }

    public static function isValid(string $scope): bool
    {
        return preg_match(self::TOKEN, $scope) === 1;
    }
}
