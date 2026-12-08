<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Resource;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Server\JsonResponder;
use Psr\Http\Message\ResponseInterface;

/**
 * Turns a refused resource request into its response (Poppy 1.0, section 7):
 * access token errors in `WWW-Authenticate`, with a challenge for each scheme
 * the resource accepts; Session, version and request errors as a JSON body
 * with HTTP 400; a rate limit as 429 with `Retry-After`.
 */
final readonly class ResourceErrors
{
    /** @param list<string> $dpopAlgorithms */
    public function __construct(
        private JsonResponder $responder,
        private array $dpopAlgorithms,
    ) {}

    /**
     * @param bool        $dpop             whether this resource accepts DPoP-bound tokens
     * @param bool        $bearer           whether it accepts Bearer tokens
     * @param string|null $resourceMetadata its protected resource metadata URL (RFC 9728 §5.1)
     */
    public function response(PoppyError $error, bool $dpop = true, bool $bearer = false, ?string $resourceMetadata = null): ResponseInterface
    {
        $response = $this->responder->error($error);
        if (!$error->isTokenError()) {
            return $response;
        }

        return $response->withHeader('WWW-Authenticate', Challenge::header($error, $this->dpopAlgorithms, $dpop, $bearer, $resourceMetadata));
    }
}
