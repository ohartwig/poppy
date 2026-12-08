<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Resource;

use Koh\Poppy\Dpop\DpopVerifier;
use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Server\Model\AccessToken;
use Koh\Poppy\Server\Model\Session;
use Koh\Poppy\Server\Model\TokenType;
use Koh\Poppy\Server\Secrets;
use Koh\Poppy\Server\Storage\PoppyStorage;
use Koh\Poppy\Session\ProtocolVersion;
use Koh\Poppy\Session\SessionJwtVerifier;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Verifies a request at an API, a feedback or browser-session endpoint, or an
 * MCP server (Poppy 1.0, 3.4, 4.5, 5.3 and section 7), in this order:
 *
 * 1. `Poppy-Version` names a version this Company serves (3.4).
 * 2. The Session header verifies (5.2, 5.3), and its `ath` matches the access
 *    token if the request carries one.
 * 3. The access token, if any: read from the Authorization header only, sent
 *    with the scheme it was issued for, valid for this resource, proven with
 *    its DPoP key when DPoP-bound, issued to the Session JWT's `client_id`,
 *    and still backed by a usable refresh token — so revocation takes effect
 *    on the next request (RFC 7009 §2.1).
 * 4. The Session, by `client_id`, `sid` and User ID: an unknown combination
 *    starts one, an ended one is `session_ended`, and one whose Agent ID
 *    differs is refused. A Session that used one account and now sees a
 *    token for another ends (5.4).
 *
 * A Bearer token is valid at exactly the service whose resource it was
 * issued for, and nowhere else, other paths on the same host included.
 */
final readonly class ResourceGuard
{
    public function __construct(
        private SessionJwtVerifier $sessions,
        private PoppyStorage $storage,
        private DpopVerifier $dpop,
        private ClockInterface $clock,
        private int $sessionLifetime,
        private bool $rejectReplayedProofs = false,
    ) {}

    /**
     * @param string      $htu      the public URL of this request, without query
     * @param string|null $resource the resource identifier of this service when it has its own (an MCP server's URL); null for the default token
     *
     * @throws PoppyError version_unsupported, invalid_session or session_ended (400);
     *                    invalid_token, invalid_dpop_proof or use_dpop_nonce (401)
     */
    public function authenticate(ServerRequestInterface $request, string $htu, ?string $resource = null): SessionContext
    {
        ProtocolVersion::check($request);

        $presented = $this->presentedToken($request);
        $verified = $this->sessions->verify($request, $htu, $presented?->value);

        $token = $presented !== null ? $this->accessToken($request, $htu, $presented, $resource) : null;
        if ($token !== null && !hash_equals($token->clientId, $verified->clientId())) {
            throw PoppyError::invalidSession('The access token was issued to another client_id.');
        }

        $now = $this->clock->now();
        $key = Session::keyFor($verified->clientId(), $verified->sid, $verified->userId);
        $session = $this->storage->findSession($key) ?? $this->storage->startSession(new Session(
            $key,
            $verified->clientId(),
            $verified->sid,
            $verified->userId,
            $verified->agentId,
            $now,
            $now->modify('+' . $this->sessionLifetime . ' seconds'),
        ));

        if ($session->hasEnded($now)) {
            throw PoppyError::sessionEnded();
        }
        if ($session->agentId !== $verified->agentId) {
            throw PoppyError::invalidSession('agent_id differs from the one the Session started with.');
        }

        if ($token === null) {
            return new SessionContext($key, $session->sid, $session->clientId, $session->userId, $session->agentId);
        }

        if (!$this->storage->bindSessionAccount($key, $token->accountId)) {
            // A second account in one Session would mix up its cart, cookie and
            // conversations; the Personal Agent starts a new Session (5.4).
            $this->storage->endSession($key, $now);

            throw PoppyError::sessionEnded('The Session used another account. Start a new Session for this one.');
        }

        return new SessionContext($key, $session->sid, $session->clientId, $session->userId, $session->agentId, $token->accountId, $token->scopes, $token->refreshTokenId);
    }

    private function presentedToken(ServerRequestInterface $request): ?PresentedToken
    {
        $headers = $request->getHeader('Authorization');
        if ($headers === []) {
            return null;
        }
        if (count($headers) !== 1 || preg_match('/^(DPoP|Bearer) ([A-Za-z0-9\-._~+\/]+=*)$/D', trim($headers[0]), $match) !== 1) {
            throw PoppyError::invalidToken('The Authorization header is malformed.');
        }

        return new PresentedToken($match[1], $match[2]);
    }

    private function accessToken(ServerRequestInterface $request, string $htu, PresentedToken $presented, ?string $resource): AccessToken
    {
        $token = $this->storage->findAccessTokenByHash(Secrets::hash($presented->value));
        $now = $this->clock->now();
        if ($token === null || $token->isExpired($now)) {
            throw PoppyError::invalidToken();
        }

        if ($token->resource !== $resource) {
            throw PoppyError::invalidToken('The token was issued for another resource.');
        }

        if ($token->type === TokenType::Bearer) {
            if ($presented->scheme !== 'Bearer') {
                throw PoppyError::invalidToken('A Bearer token is sent with the Bearer scheme.');
            }
        } else {
            if ($presented->scheme !== 'DPoP') {
                throw PoppyError::invalidToken('A DPoP-bound token must be sent with the DPoP scheme.');
            }
            $this->dpop->verify($request, $htu, $presented->value, $token->jkt, $this->rejectReplayedProofs, 401);
        }

        $refreshToken = $this->storage->findRefreshToken($token->refreshTokenId);
        if ($refreshToken === null || !$refreshToken->isUsable($now)) {
            throw PoppyError::invalidToken('The sign-in behind this token has ended.');
        }

        return $token;
    }
}
