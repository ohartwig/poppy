<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Resource\ResourceErrors;
use Koh\Poppy\Resource\ResourceGuard;
use Koh\Poppy\Server\Model\BrowserJoin;
use Koh\Poppy\Server\Storage\PoppyStorage;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Browser join with an authorized one-time code (Poppy 1.0, section 6 and
 * 10.6).
 *
 * 1. page(): the Personal Agent's browser GETs the endpoint and receives a
 *    form with a one-time code, and a `__Host-` cookie, `SameSite=Strict`,
 *    that ties the code to that browser. The page cannot be cached, framed or
 *    kept by its opener, and loading it changes no Session.
 * 2. authorize(): the Personal Agent POSTs the code to `{endpoint}/authorize`
 *    with its Session header and, to sign the browser in, an access token
 *    with `poppy:browser-sign-in`. The access token never reaches the browser.
 * 3. submit(): the browser posts the form. The code must come back with the
 *    cookie it was handed out with, be authorized and unexpired, and is used
 *    up by the first submission whatever the outcome. The integration then
 *    sets its own Session cookie for JoinedBrowser::$joinId, clears the join
 *    cookie and answers 303.
 * 4. current(): on every later request, the browser's Session — and the
 *    account, while the refresh token behind the join is still usable, so a
 *    sign-out or disconnect takes effect on the website at once.
 *
 * Neither a code someone else's browser loaded nor a code someone else
 * authorized can join a browser: the first fails the cookie check, the
 * second the Personal Agent's own rule to take codes only from its browser.
 */
final readonly class BrowserSessions
{
    public const JOIN_COOKIE = '__Host-poppy_join';

    /** Seconds a code lives: the guides suggest at most 60. */
    public const CODE_LIFETIME = 60;

    private const MAX_JSON_BYTES = 4096;

    public function __construct(
        private string $endpoint,
        private ResourceGuard $guard,
        private PoppyStorage $storage,
        private ClockInterface $clock,
        private JsonResponder $responder,
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
        private ResourceErrors $errors,
    ) {}

    /** The URL of step 2, `{browser_session_endpoint}/authorize`. */
    public function authorizeUrl(): string
    {
        return rtrim($this->endpoint, '/') . '/authorize';
    }

    /** Step 1: the page with the form and the cookie that ties its code to this browser. */
    public function page(ServerRequestInterface $request): ResponseInterface
    {
        if ($request->getMethod() !== 'GET') {
            return $this->responseFactory->createResponse(405)->withHeader('Allow', 'GET, POST');
        }

        $now = $this->clock->now();
        $code = Secrets::token('bc_');
        $binding = Secrets::token('pj_');
        $expires = $now->modify('+' . self::CODE_LIFETIME . ' seconds');
        $this->storage->saveBrowserJoin(new BrowserJoin(Secrets::id('bj_'), Secrets::hash($code), Secrets::hash($binding), $now, $expires, $expires));

        $action = htmlspecialchars((string) parse_url($this->endpoint, PHP_URL_PATH), ENT_QUOTES | ENT_HTML5);
        $html = '<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Connecting</title></head><body>'
            . '<form method="post" action="' . $action . '">'
            . '<input type="hidden" name="code" value="' . htmlspecialchars($code, ENT_QUOTES | ENT_HTML5) . '">'
            . '<button>Continue</button></form></body></html>';

        return self::hardened($this->responseFactory->createResponse(200))
            ->withHeader('Content-Type', 'text/html; charset=utf-8')
            ->withHeader('Set-Cookie', sprintf('%s=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict', self::JOIN_COOKIE, $binding, self::CODE_LIFETIME))
            ->withBody($this->streamFactory->createStream($html));
    }

    /** Step 2: the Personal Agent authorizes the code for its Session, and with an access token for the account. */
    public function authorize(ServerRequestInterface $request): ResponseInterface
    {
        try {
            if ($request->getMethod() !== 'POST') {
                throw PoppyError::invalidRequest('The authorize endpoint accepts POST only.');
            }

            $context = $this->guard->authenticate($request, $this->authorizeUrl());
            if ($context->isSignedIn() && !$context->hasScope(Scopes::BROWSER_SIGN_IN)) {
                throw PoppyError::insufficientScope([Scopes::BROWSER_SIGN_IN]);
            }

            $code = self::jsonCode($request);
            $authorized = $code !== null && $this->storage->authorizeBrowserJoin(
                Secrets::hash($code),
                $context->sessionKey,
                $context->accountId,
                $context->refreshTokenId,
                $context->scopes,
                $this->clock->now(),
            );
            if (!$authorized) {
                throw PoppyError::invalidRequest('The code is unknown, expired, or already authorized.');
            }
        } catch (PoppyError $error) {
            return $this->errors->response($error);
        }

        return $this->responder->empty(204);
    }

    /**
     * Step 3: the browser submits the form.
     *
     * @throws PoppyError invalid_request; answer it with an error page and HTTP 400, setting no cookie
     */
    public function submit(ServerRequestInterface $request): JoinedBrowser
    {
        if ($request->getMethod() !== 'POST') {
            throw PoppyError::invalidRequest('The form is submitted with POST.');
        }

        $code = FormParameters::from($request)['code'] ?? '';
        $hash = Secrets::hash($code);
        $join = $code === '' ? null : $this->storage->findBrowserJoinByCode($hash);
        $now = $this->clock->now();

        // Used up by the first submission, whatever the outcome (section 6).
        if ($join === null || !$this->storage->submitBrowserJoin($hash, $now)) {
            throw PoppyError::invalidRequest('The code is unknown or was already used.');
        }

        $binding = $request->getCookieParams()[self::JOIN_COOKIE] ?? null;
        if (!is_string($binding) || $binding === '' || !hash_equals($join->bindingHash, Secrets::hash($binding))) {
            throw PoppyError::invalidRequest('The code was not loaded in this browser.');
        }
        if ($join->authorizedAt === null || $join->sessionKey === null || $now >= $join->codeExpiresAt) {
            throw PoppyError::invalidRequest('The code was not authorized, or has expired.');
        }

        $session = $this->storage->findSession($join->sessionKey);
        if ($session === null || $session->hasEnded($now)) {
            throw PoppyError::invalidRequest('The Session has ended.');
        }

        // The cookie never outlives the Session (section 6).
        $this->storage->extendBrowserJoin($join->id, $session->expiresAt);

        return $this->joined($join, $join->sessionKey, $session->clientId, $session->userId, $session->expiresAt, $now);
    }

    /** The Set-Cookie value that clears the join cookie after step 3. */
    public static function clearJoinCookie(): string
    {
        return self::JOIN_COOKIE . '=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict';
    }

    /** Step 4: the browser's Session behind the integration's cookie, while it lasts. */
    public function current(string $joinId): ?JoinedBrowser
    {
        $join = $this->storage->findBrowserJoin($joinId);
        $now = $this->clock->now();
        if ($join === null || $join->submittedAt === null || $join->sessionKey === null || $now >= $join->expiresAt) {
            return null;
        }

        $session = $this->storage->findSession($join->sessionKey);
        if ($session === null || $session->hasEnded($now)) {
            return null;
        }

        return $this->joined($join, $join->sessionKey, $session->clientId, $session->userId, $join->expiresAt, $now);
    }

    private function joined(BrowserJoin $join, string $sessionKey, string $clientId, string $userId, \DateTimeImmutable $expiresAt, \DateTimeImmutable $now): JoinedBrowser
    {
        $accountId = null;
        $scopes = [];
        if ($join->accountId !== null && $join->refreshTokenId !== null) {
            $refreshToken = $this->storage->findRefreshToken($join->refreshTokenId);
            if ($refreshToken !== null && $refreshToken->isUsable($now)) {
                $accountId = $join->accountId;
                $scopes = $join->scopes;
            }
        }

        return new JoinedBrowser($join->id, $sessionKey, $clientId, $userId, $accountId, $scopes, $expiresAt);
    }

    private static function jsonCode(ServerRequestInterface $request): ?string
    {
        $contentType = strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'))[0]));
        $body = (string) $request->getBody();
        if ($contentType !== 'application/json' || strlen($body) > self::MAX_JSON_BYTES) {
            return null;
        }

        try {
            $decoded = json_decode($body, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        $code = is_array($decoded) ? ($decoded['code'] ?? null) : null;

        return is_string($code) && $code !== '' ? $code : null;
    }

    private static function hardened(ResponseInterface $response): ResponseInterface
    {
        return $response
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Content-Security-Policy', "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
            ->withHeader('Cross-Origin-Opener-Policy', 'same-origin')
            ->withHeader('Referrer-Policy', 'no-referrer')
            ->withHeader('X-Content-Type-Options', 'nosniff');
    }
}
