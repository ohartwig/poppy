<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Session;

use Koh\Poppy\Assertion\JwtChecks;
use Koh\Poppy\Client\ClientMetadataResolver;
use Koh\Poppy\Client\ClientPolicy;
use Koh\Poppy\Exception\InvalidClientMetadata;
use Koh\Poppy\Exception\InvalidJose;
use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Http\Url;
use Koh\Poppy\Jose\Algorithm;
use Koh\Poppy\Jose\Base64Url;
use Koh\Poppy\Jose\Jwk;
use Koh\Poppy\Jose\Jws;
use Koh\Poppy\Replay\ReplayGuard;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Verifies the `Poppy-Session` header (Poppy 1.0, 5.2 and 5.3).
 *
 * A Session JWT is signed for one request by a delegated key, and carries in
 * its `poppy_dlg` header the delegation — signed by a key from the Personal
 * Agent's `jwks_uri` — that vouches for that key. Every check below has to
 * pass before anything in it is used:
 *
 * - the Session JWT is typed `poppy-session+jwt` and signed with ES256 and
 *   nothing else, so no other JWT, no `none` and no HMAC passes as one;
 * - `aud` is exactly this Company's identifier, `htm` and `htu` are this
 *   request's method and public URL, `iat` is inside the acceptance window,
 *   and `ath` is the hash of the access token the request carries — or absent
 *   when it carries none;
 * - the delegation is typed `poppy-delegation+jwt`, signed with ES256 or
 *   PS384 by the key its `kid` names in the verified `jwks_uri`, issued by the
 *   same `client_id`, unexpired, and lasts at most 24 hours;
 * - the Session JWT verifies with the delegation's `cnf.jwk`, which must be a
 *   public P-256 key, and its `kid` is that key's RFC 7638 thumbprint;
 * - its `jti` is used once (the replay guard; RFC 9449 §11.1 allows it).
 *
 * The checks that need no network run first, so a malformed or refused
 * request never makes this server fetch a client metadata document. Every
 * failure is `invalid_session` (HTTP 400): 5.3 keeps it out of the 401 an
 * OAuth library would take as a problem with the access token.
 */
final readonly class SessionJwtVerifier
{
    public const HEADER = 'Poppy-Session';

    public const TYPE = 'poppy-session+jwt';

    public const DELEGATION_TYPE = 'poppy-delegation+jwt';

    /** A delegation lasts at most 24 hours (5.2). */
    private const MAX_DELEGATION_LIFETIME = 86400;

    private const MAX_ID_LENGTH = 255;

    /** Session IDs use the characters of Conversation IDs: 1 to 256 of the URL-safe base64 alphabet (8.2). */
    private const SID = '/^[A-Za-z0-9_-]{1,256}$/D';

    /** @param int $window seconds a Session JWT's `iat` may lie before or after now, besides the clock skew */
    public function __construct(
        private string $identifier,
        private ClientMetadataResolver $resolver,
        private ClientPolicy $policy,
        private ReplayGuard $replayGuard,
        private ClockInterface $clock,
        private int $window = 60,
    ) {}

    /**
     * @param string      $htu         the public URL of this request, without query
     * @param string|null $accessToken the access token the request carries, whose hash must be in `ath`
     *
     * @throws PoppyError invalid_session
     */
    public function verify(ServerRequestInterface $request, string $htu, ?string $accessToken): VerifiedSessionJwt
    {
        $values = $request->getHeader(self::HEADER);
        if ($values === []) {
            throw PoppyError::invalidSession('The Poppy-Session header is required.');
        }
        if (count($values) !== 1) {
            throw PoppyError::invalidSession('Exactly one Poppy-Session header is allowed.');
        }

        $jwt = $this->parse(trim($values[0]), 'Session JWT');
        if ($jwt->type() !== self::TYPE) {
            throw PoppyError::invalidSession('typ must be ' . self::TYPE);
        }
        if ($jwt->algorithm() !== Algorithm::ES256) {
            throw PoppyError::invalidSession('a Session JWT is signed with ES256');
        }

        $clientId = $jwt->string('iss');
        if ($clientId === null || !Url::isHttps($clientId)) {
            throw PoppyError::invalidSession('iss must be the Personal Agent\'s client_id');
        }
        $this->checkClaims($jwt, $request, $htu, $accessToken);

        $delegation = $this->parse($this->headerString($jwt, 'poppy_dlg'), 'delegation');
        $delegatedKey = $this->checkDelegation($delegation, $clientId);
        $keyId = $this->headerString($jwt, 'kid');
        if (!hash_equals($delegatedKey->thumbprint(), $keyId)) {
            throw PoppyError::invalidSession('kid must be the thumbprint of the delegated key');
        }

        if (!$this->policy->accepts($clientId)) {
            throw PoppyError::invalidSession('this Personal Agent is not accepted');
        }

        try {
            $client = $this->resolver->resolve($clientId);
        } catch (InvalidClientMetadata $exception) {
            throw PoppyError::invalidSession($exception->getMessage());
        }

        $failure = JwtChecks::signature($delegation, $client->keys, [Algorithm::ES256, Algorithm::PS384]);
        if ($failure !== null) {
            throw PoppyError::invalidSession('delegation: ' . $failure);
        }
        if (!$delegatedKey->verify(Algorithm::ES256, $jwt->signingInput, $jwt->signature)) {
            throw PoppyError::invalidSession('the Session JWT does not verify with the delegated key');
        }

        $until = new \DateTimeImmutable('@' . ((int) $jwt->integer('iat') + $this->window + JwtChecks::LEEWAY + 1));
        if (!$this->replayGuard->claim('session-jwt:' . $clientId, (string) $jwt->string('jti'), $until)) {
            throw PoppyError::invalidSession('the Session JWT was already used');
        }

        $agentId = $jwt->claims['agent_id'] ?? null;

        return new VerifiedSessionJwt($client, (string) $jwt->string('sid'), (string) $jwt->string('sub'), is_string($agentId) ? $agentId : null);
    }

    private function checkClaims(Jws $jwt, ServerRequestInterface $request, string $htu, ?string $accessToken): void
    {
        $audience = $jwt->claims['aud'] ?? null;
        if (!is_string($audience) || $audience !== $this->identifier) {
            throw PoppyError::invalidSession('aud must be exactly ' . $this->identifier);
        }

        $sid = $jwt->string('sid');
        if ($sid === null || preg_match(self::SID, $sid) !== 1) {
            throw PoppyError::invalidSession('sid must be 1 to 256 URL-safe base64 characters');
        }

        $userId = $jwt->string('sub');
        if ($userId === null || strlen($userId) > self::MAX_ID_LENGTH) {
            throw PoppyError::invalidSession('sub must be the User ID');
        }

        if (array_key_exists('agent_id', $jwt->claims)) {
            $agentId = $jwt->claims['agent_id'];
            if (!is_string($agentId) || $agentId === '' || strlen($agentId) > self::MAX_ID_LENGTH) {
                throw PoppyError::invalidSession('agent_id must be a non-empty string');
            }
        }

        if ($jwt->string('htm') !== $request->getMethod()) {
            throw PoppyError::invalidSession('htm does not match the request method');
        }
        $claimed = $jwt->string('htu');
        $expected = Url::normalizeForHtu($htu);
        if ($claimed === null || $expected === null || Url::normalizeForHtu($claimed) !== $expected) {
            throw PoppyError::invalidSession('htu does not match the request URL');
        }

        $issuedAt = $jwt->integer('iat');
        if ($issuedAt === null || abs($this->clock->now()->getTimestamp() - $issuedAt) > $this->window + JwtChecks::LEEWAY) {
            throw PoppyError::invalidSession('iat is outside the acceptance window');
        }

        $failure = JwtChecks::jti($jwt);
        if ($failure !== null) {
            throw PoppyError::invalidSession($failure);
        }

        $ath = $jwt->claims['ath'] ?? null;
        if ($accessToken === null) {
            if (array_key_exists('ath', $jwt->claims)) {
                throw PoppyError::invalidSession('ath must be absent on a request without an access token');
            }
        } elseif (!is_string($ath) || !hash_equals(Base64Url::encode(hash('sha256', $accessToken, true)), $ath)) {
            throw PoppyError::invalidSession('ath does not match the access token');
        }
    }

    /** Everything about the delegation that needs no network; returns the delegated key. */
    private function checkDelegation(Jws $delegation, string $clientId): Jwk
    {
        if ($delegation->type() !== self::DELEGATION_TYPE) {
            throw PoppyError::invalidSession('delegation typ must be ' . self::DELEGATION_TYPE);
        }
        if (!in_array($delegation->algorithm(), [Algorithm::ES256, Algorithm::PS384], true)) {
            throw PoppyError::invalidSession('a delegation is signed with ES256 or PS384');
        }
        if ($delegation->keyId() === null) {
            throw PoppyError::invalidSession('a delegation names its signing key in kid');
        }
        if ($delegation->string('iss') !== $clientId) {
            throw PoppyError::invalidSession('the delegation\'s iss must be the Session JWT\'s iss');
        }

        $issuedAt = $delegation->integer('iat');
        $expiresAt = $delegation->integer('exp');
        $now = $this->clock->now()->getTimestamp();
        if ($issuedAt === null || $expiresAt === null) {
            throw PoppyError::invalidSession('the delegation needs iat and exp');
        }
        if ($expiresAt <= $issuedAt || $expiresAt - $issuedAt > self::MAX_DELEGATION_LIFETIME) {
            throw PoppyError::invalidSession('a delegation lasts at most 24 hours');
        }
        if ($expiresAt <= $now - JwtChecks::LEEWAY) {
            throw PoppyError::invalidSession('the delegation has expired');
        }
        if ($issuedAt > $now + JwtChecks::LEEWAY) {
            throw PoppyError::invalidSession('the delegation is issued in the future');
        }
        if ($delegation->string('jti') === null) {
            throw PoppyError::invalidSession('the delegation needs a jti');
        }

        $confirmation = $delegation->claims['cnf'] ?? null;
        $jwk = is_array($confirmation) ? ($confirmation['jwk'] ?? null) : null;
        if (!is_array($jwk)) {
            throw PoppyError::invalidSession('the delegation carries no cnf.jwk');
        }

        try {
            $key = Jwk::fromArray($jwk);
        } catch (InvalidJose $exception) {
            throw PoppyError::invalidSession('cnf.jwk: ' . $exception->getMessage());
        }
        if (!$key->supports(Algorithm::ES256)) {
            throw PoppyError::invalidSession('the delegated key must be a P-256 key');
        }

        return $key;
    }

    private function parse(string $compact, string $what): Jws
    {
        try {
            return Jws::parse($compact);
        } catch (InvalidJose $exception) {
            throw PoppyError::invalidSession($what . ': ' . $exception->getMessage());
        }
    }

    private function headerString(Jws $jws, string $name): string
    {
        $value = $jws->header[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw PoppyError::invalidSession('the Session JWT header needs ' . $name);
        }

        return $value;
    }
}
