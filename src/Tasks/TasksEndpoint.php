<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tasks;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * `GET {tasks.endpoint}` (Poppy 1.0, section 9).
 *
 * Personal Agents call it with the Session header and no access token. This
 * implementation gives every Session the same response, so — as section 9
 * allows — it serves it without verifying the header, and lets shared caches
 * keep it for a few minutes.
 */
final readonly class TasksEndpoint
{
    private const MAX_AGE = 300;

    public function __construct(
        private TaskCoverage $coverage,
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
    ) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (!in_array($request->getMethod(), ['GET', 'HEAD'], true)) {
            return $this->responseFactory->createResponse(405)->withHeader('Allow', 'GET, HEAD');
        }

        $body = $this->coverage->toArray();

        return $this->responseFactory->createResponse(200)
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('Cache-Control', 'public, max-age=' . self::MAX_AGE)
            ->withBody($this->streamFactory->createStream(json_encode($body === [] ? new \stdClass() : $body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)));
    }
}
