<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Session;

use Koh\Poppy\Exception\PoppyError;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The protocol version this package serves, and the `Poppy-Version` check
 * every endpoint that verifies the Session header makes (Poppy 1.0, 3.4).
 *
 * From 1.0, versions with the same major version are compatible, and a later
 * minor version adds only what older Personal Agents can ignore. So a request
 * that declares 1.x is handled as 1.0 — never under another version — and a
 * Company that adds a 1.1 feature offers it only to requests that declare it.
 */
final class ProtocolVersion
{
    public const CURRENT = '1.0';

    public const HEADER = 'Poppy-Version';

    private const MAJOR = 1;

    /**
     * The version the request declares, `major.minor`.
     *
     * @throws PoppyError version_unsupported
     */
    public static function check(ServerRequestInterface $request): string
    {
        $values = $request->getHeader(self::HEADER);
        if (count($values) !== 1 || preg_match('/^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$/D', trim($values[0]), $match) !== 1) {
            throw PoppyError::versionUnsupported();
        }
        if ((int) $match[1] !== self::MAJOR) {
            throw PoppyError::versionUnsupported();
        }

        return $match[0];
    }
}
