<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Feedback;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Resource\ResourceErrors;
use Koh\Poppy\Resource\ResourceGuard;
use Koh\Poppy\Server\JsonResponder;
use Koh\Poppy\Server\NoRateLimit;
use Koh\Poppy\Server\RateLimiter;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * `POST {feedback.endpoint}` (Poppy 1.0, 9.3). The endpoint is listed in the
 * tasks response, not in `poppy.json`.
 *
 * The Session header is verified before a report is attributed to a
 * Personal Agent, User and Session; signed in or out, no scope is needed.
 * The answer is 202 with no body.
 */
final readonly class FeedbackEndpoint
{
    private const MAX_BYTES = 8192;

    public function __construct(
        private string $endpoint,
        private ResourceGuard $guard,
        private FeedbackSink $sink,
        private JsonResponder $responder,
        private ResourceErrors $errors,
        private ClockInterface $clock,
        private RateLimiter $rateLimiter = new NoRateLimit(),
    ) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        try {
            if ($request->getMethod() !== 'POST') {
                throw PoppyError::invalidRequest('The feedback endpoint accepts POST only.');
            }
            $session = $this->guard->authenticate($request, $this->endpoint);
        } catch (PoppyError $error) {
            return $this->errors->response($error);
        }

        try {
            $retryAfter = $this->rateLimiter->hit('feedback', $session->clientId);
            if ($retryAfter !== null) {
                throw PoppyError::rateLimited($retryAfter);
            }

            $body = (string) $request->getBody();
            if (strlen($body) > self::MAX_BYTES) {
                throw PoppyError::invalidRequest('The report is too large.');
            }

            $this->sink->record(FeedbackReport::fromJson($body), $session, $this->clock->now());
        } catch (PoppyError $error) {
            // 9.3 points to 8.13 for these: a body with `error` only.
            return $error->hasCode()
                ? $this->responder->json(['error' => $error->error], $error->status, $error->headers)
                : $this->responder->error($error);
        }

        return $this->responder->empty(202);
    }
}
