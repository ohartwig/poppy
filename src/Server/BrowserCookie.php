<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Jose\Base64Url;

/**
 * The value of the cookie that ties a Personal Agent's browser to its Session
 * (Poppy 1.0, section 6).
 *
 * It carries the id of a completed browser join (JoinedBrowser::$joinId) with
 * an HMAC under an application secret, so no one can make a cookie for a join
 * they only know the id of. Everything else the cookie must do — act for the
 * account and scopes authorized at the join, stop acting for the account at
 * sign-out, never outlive the Session — comes from BrowserSessions::current()
 * on every request.
 */
final readonly class BrowserCookie
{
    private const MIN_SECRET_BYTES = 32;

    public function __construct(#[\SensitiveParameter] private string $secret)
    {
        if (strlen($secret) < self::MIN_SECRET_BYTES) {
            throw new \InvalidArgumentException('The cookie secret must be at least 32 bytes.');
        }
    }

    public function value(string $sessionId): string
    {
        return $sessionId . '.' . $this->mac($sessionId);
    }

    /** The Session id in a cookie this application issued, or null for anything else. */
    public function sessionId(string $value): ?string
    {
        $dot = strrpos($value, '.');
        if ($dot === false) {
            return null;
        }

        $sessionId = substr($value, 0, $dot);

        return $sessionId !== '' && hash_equals($this->mac($sessionId), substr($value, $dot + 1)) ? $sessionId : null;
    }

    private function mac(string $sessionId): string
    {
        return Base64Url::encode(hash_hmac('sha256', 'poppy-browser-cookie|' . $sessionId, $this->secret, true));
    }
}
