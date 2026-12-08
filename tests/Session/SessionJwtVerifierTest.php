<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Session;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Jose\Base64Url;
use Koh\Poppy\Session\SessionJwtVerifier;
use Koh\Poppy\Session\VerifiedSessionJwt;
use Koh\Poppy\Tests\Support\KeyPair;
use Koh\Poppy\Tests\Support\PersonalAgent;
use Koh\Poppy\Tests\Support\TestCompany;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Session header (Poppy 1.0, 5.2 and 5.3): every check, and a JWT that
 * fails each one.
 */
final class SessionJwtVerifierTest extends TestCase
{
    private const URL = 'https://shop.example/api/orders';

    private TestCompany $company;

    private PersonalAgent $agent;

    protected function setUp(): void
    {
        $this->company = new TestCompany();
        $this->agent = new PersonalAgent();
        $this->agent->publish($this->company->http);
    }

    public function testAValidSessionJwtNamesTheAgentUserAndSession(): void
    {
        $verified = $this->verify($this->jwt(overrides: ['agent_id' => 'agt_travel']));

        self::assertSame($this->agent->clientId, $verified->clientId());
        self::assertSame(PersonalAgent::SID, $verified->sid);
        self::assertSame(PersonalAgent::USER, $verified->userId);
        self::assertSame('agt_travel', $verified->agentId);
        self::assertSame('Example Agent', $verified->client->displayName());
    }

    public function testWithAnAccessTokenAthMustMatchIt(): void
    {
        $verified = $this->verify($this->jwt(accessToken: 'pat_abc'), 'pat_abc');
        self::assertNull($verified->agentId);

        $this->assertRefused($this->jwt(accessToken: 'pat_abc'), 'ath does not match', 'pat_other');
        $this->assertRefused($this->jwt(), 'ath does not match', 'pat_abc');
        $this->assertRefused($this->jwt(accessToken: 'pat_abc'), 'ath must be absent', null);
    }

    public function testIatIsAcceptedAtTheEdgesOfTheWindow(): void
    {
        $now = $this->company->clock->now()->getTimestamp();

        self::assertSame(PersonalAgent::USER, $this->verify($this->jwt(overrides: ['iat' => $now - 90]))->userId);
        self::assertSame(PersonalAgent::USER, $this->verify($this->jwt(overrides: ['iat' => $now + 90]))->userId);
    }

    public function testADelegationSignedWithPs384IsAccepted(): void
    {
        $agent = new PersonalAgent(signingKey: KeyPair::pss(kid: 'blind-1'));
        $agent->publish($this->company->http);
        $now = $this->company->clock->now();

        $verified = $this->verify($agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now));

        self::assertSame($agent->clientId, $verified->clientId());
    }

    public function testTheHeaderIsRequiredOnce(): void
    {
        $this->expectRefusal('required', fn () => $this->company->server->sessionVerifier()->verify(new ServerRequest('POST', self::URL), self::URL, null));
        $jwt = $this->jwt();
        $this->expectRefusal('Exactly one', fn () => $this->company->server->sessionVerifier()->verify(
            (new ServerRequest('POST', self::URL))->withAddedHeader(SessionJwtVerifier::HEADER, $jwt)->withAddedHeader(SessionJwtVerifier::HEADER, $jwt),
            self::URL,
            null,
        ));
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function brokenClaims(): iterable
    {
        $now = (new \DateTimeImmutable('2026-10-27 12:00:00 UTC'))->getTimestamp();

        yield 'aud is another Company' => [['aud' => 'https://other.example'], 'aud must be exactly'];
        yield 'aud is the token endpoint' => [['aud' => TestCompany::ISSUER . '/token'], 'aud must be exactly'];
        yield 'aud is an array' => [['aud' => [TestCompany::ISSUER]], 'aud must be exactly'];
        yield 'iss is not HTTPS' => [['iss' => 'http://agent.example/agent.json'], 'iss must be'];
        yield 'iss is missing' => [['iss' => null], 'iss must be'];
        yield 'sid has other characters' => [['sid' => 'a b'], 'sid must be'];
        yield 'sid is too long' => [['sid' => str_repeat('a', 257)], 'sid must be'];
        yield 'sid is missing' => [['sid' => null], 'sid must be'];
        yield 'sub is missing' => [['sub' => null], 'sub must be'];
        yield 'sub is too long' => [['sub' => str_repeat('u', 256)], 'sub must be'];
        yield 'agent_id is empty' => [['agent_id' => ''], 'agent_id'];
        yield 'agent_id is a number' => [['agent_id' => 5], 'agent_id'];
        yield 'htm is another method' => [['htm' => 'GET'], 'htm does not match'];
        yield 'htu is another URL' => [['htu' => 'https://shop.example/api/other'], 'htu does not match'];
        yield 'htu is on another host' => [['htu' => 'https://evil.example/api/orders'], 'htu does not match'];
        yield 'htu is missing' => [['htu' => null], 'htu does not match'];
        yield 'iat is just too old' => [['iat' => $now - 91], 'acceptance window'];
        yield 'iat is just too far in the future' => [['iat' => $now + 91], 'acceptance window'];
        yield 'iat is a string' => [['iat' => (string) $now], 'acceptance window'];
        yield 'iat is missing' => [['iat' => null], 'acceptance window'];
        yield 'jti is missing' => [['jti' => null], 'jti'];
        yield 'jti is too short to carry 128 bits' => [['jti' => 'abc'], 'jti'];
    }

    /** @param array<string, mixed> $overrides */
    #[DataProvider('brokenClaims')]
    public function testEachClaimIsChecked(array $overrides, string $reason): void
    {
        $this->assertRefused($this->jwt(overrides: $overrides), $reason);
    }

    public function testTheSessionJwtMustBeTypedAndSignedWithEs256(): void
    {
        $now = $this->company->clock->now();
        $this->assertRefused($this->jwt(header: ['typ' => 'JWT']), 'typ must be');
        $this->assertRefused($this->jwt(header: ['typ' => 'dpop+jwt']), 'typ must be');
        $this->assertRefused($this->jwt(header: ['typ' => SessionJwtVerifier::DELEGATION_TYPE]), 'typ must be');

        // Signed by an ES384 key: a valid signature, the wrong algorithm.
        $this->assertRefused($this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now, key: KeyPair::ec('P-384')), 'ES256');
        // RS256 and PS384 are not Session JWT algorithms, whatever key signed them.
        $this->assertRefused($this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now, key: KeyPair::rsa()), 'ES256');
        $this->assertRefused($this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now, key: KeyPair::pss()), 'ES256');
    }

    public function testAlgNoneAndHmacAreRefused(): void
    {
        foreach (['none', 'HS256'] as $alg) {
            $header = ['alg' => $alg, 'typ' => SessionJwtVerifier::TYPE, 'kid' => $this->agent->delegatedKey->thumbprint(), 'poppy_dlg' => $this->agent->delegation($this->company->clock->now())];
            $unsigned = $this->unsigned($header, $this->claims()) . ($alg === 'none' ? '' : Base64Url::encode(hash_hmac('sha256', 'x', 'secret', true)));
            $this->assertRefused($unsigned, $alg === 'none' ? 'not three non-empty segments' : 'ES256');
        }
    }

    public function testASignatureFromAnotherKeyThanTheDelegatedOneIsRefused(): void
    {
        $now = $this->company->clock->now();

        $this->assertRefused($this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now, key: KeyPair::ec()), 'does not verify with the delegated key');
    }

    public function testASessionJwtSignedDirectlyWithTheJwksKeyIsRefused(): void
    {
        $now = $this->company->clock->now();
        $claims = $this->claims();

        $withoutDelegation = $this->agent->signingKey->sign($claims, ['typ' => SessionJwtVerifier::TYPE, 'kid' => 'sig-1']);
        $this->assertRefused($withoutDelegation, 'needs poppy_dlg');

        // A delegation for some key, but the JWT signed by the jwks key itself.
        $mismatched = $this->agent->signingKey->sign($claims, ['typ' => SessionJwtVerifier::TYPE, 'kid' => $this->agent->delegatedKey->thumbprint(), 'poppy_dlg' => $this->agent->delegation($now)]);
        $this->assertRefused($mismatched, 'does not verify with the delegated key');
    }

    public function testKidMustBeTheDelegatedKeysThumbprint(): void
    {
        $this->assertRefused($this->jwt(header: ['kid' => 'sig-1']), 'thumbprint of the delegated key');
        $this->assertRefused($this->jwt(header: ['kid' => '']), 'needs kid');
        $this->assertRefused($this->jwt(header: ['kid' => KeyPair::ec()->thumbprint()]), 'thumbprint of the delegated key');
    }

    /** @return iterable<string, array{\Closure(PersonalAgent, \DateTimeImmutable): string, string}> */
    public static function brokenDelegations(): iterable
    {
        yield 'not a JWS' => [static fn (): string => 'garbage', 'delegation:'];
        yield 'typed as a Session JWT' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, header: ['typ' => SessionJwtVerifier::TYPE]), 'delegation typ'];
        yield 'untyped' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, header: ['typ' => 'JWT']), 'delegation typ'];
        yield 'signed with RS256' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, signer: KeyPair::rsa(kid: 'sig-1')), 'ES256 or PS384'];
        yield 'without kid' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => KeyPair::ec()->sign(['iss' => $a->clientId, 'cnf' => ['jwk' => $a->delegatedKey->publicJwk], 'iat' => $n->getTimestamp(), 'exp' => $n->getTimestamp() + 60, 'jti' => PersonalAgent::jti()], ['typ' => SessionJwtVerifier::DELEGATION_TYPE]), 'names its signing key'];
        yield 'signed by a key not in jwks_uri' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, signer: KeyPair::ec(kid: 'sig-1')), 'delegation: signature does not verify'];
        yield 'naming an unknown kid' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, signer: KeyPair::ec(kid: 'other')), 'delegation: signature does not verify'];
        yield 'issued by another client' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['iss' => 'https://other.example/agent.json']), 'delegation\'s iss'];
        yield 'expired' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['iat' => $n->getTimestamp() - 7200, 'exp' => $n->getTimestamp() - 60]), 'expired'];
        yield 'longer than 24 hours' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['exp' => $n->getTimestamp() + 86400]), '24 hours'];
        yield 'exp before iat' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['iat' => $n->getTimestamp(), 'exp' => $n->getTimestamp() - 1]), '24 hours'];
        yield 'issued in the future' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['iat' => $n->getTimestamp() + 600, 'exp' => $n->getTimestamp() + 1200]), 'future'];
        yield 'without exp' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['exp' => null]), 'iat and exp'];
        yield 'without jti' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['jti' => null]), 'jti'];
        yield 'without cnf' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['cnf' => null]), 'cnf.jwk'];
        yield 'with a private key in cnf' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['cnf' => ['jwk' => $a->delegatedKey->publicJwk + ['d' => 'AAAA']]]), 'private'];
        yield 'with a P-384 key in cnf' => [static fn (PersonalAgent $a, \DateTimeImmutable $n): string => $a->delegation($n, ['cnf' => ['jwk' => KeyPair::ec('P-384')->publicJwk]]), 'P-256'];
    }

    /** @param \Closure(PersonalAgent, \DateTimeImmutable): string $delegation */
    #[DataProvider('brokenDelegations')]
    public function testEachDelegationCheckHolds(\Closure $delegation, string $reason): void
    {
        $now = $this->company->clock->now();

        $this->assertRefused($this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now, delegation: $delegation($this->agent, $now)), $reason);
    }

    public function testADelegationIsCheckedForTheSessionJwtsIssuer(): void
    {
        $other = new PersonalAgent('https://other.example/agent.json', 'https://other.example/jwks.json', 'https://other.example/cb');
        $other->publish($this->company->http);
        $now = $this->company->clock->now();

        // The other agent's valid delegation, carried in a JWT naming this agent.
        $this->assertRefused($this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $now, delegation: $other->delegation($now)), 'delegation\'s iss');
    }

    public function testAReplayedJtiIsRefused(): void
    {
        $jwt = $this->jwt();
        $this->verify($jwt);

        $this->assertRefused($jwt, 'already used');
    }

    public function testARefusedAgentFetchesNothing(): void
    {
        $company = new TestCompany(blocked: [$this->agent->clientId]);
        $this->agent->publish($company->http);
        $jwt = $this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $company->clock->now());

        $this->expectRefusal('not accepted', fn () => $company->server->sessionVerifier()->verify($this->request($jwt), self::URL, null));
        self::assertSame([], $company->http->requested);
    }

    public function testABrokenRequestFetchesNothing(): void
    {
        $this->assertRefused($this->jwt(overrides: ['aud' => 'https://other.example']), 'aud');
        self::assertSame([], $this->company->http->requested, 'every check without the network runs first');
    }

    public function testAnUnreachableClientIsInvalidSession(): void
    {
        $agent = new PersonalAgent('https://gone.example/agent.json', 'https://gone.example/jwks.json', 'https://gone.example/cb');

        $this->assertRefused($agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $this->company->clock->now()), 'could not be fetched');
    }

    /**
     * @param array<string, mixed> $overrides
     * @param array<string, mixed> $header
     */
    private function jwt(?string $accessToken = null, array $overrides = [], array $header = []): string
    {
        return $this->agent->sessionJwt('POST', self::URL, TestCompany::ISSUER, $this->company->clock->now(), $accessToken, $overrides, $header);
    }

    /** @return array<string, mixed> */
    private function claims(): array
    {
        $now = $this->company->clock->now()->getTimestamp();

        return ['iss' => $this->agent->clientId, 'aud' => TestCompany::ISSUER, 'sid' => PersonalAgent::SID, 'sub' => PersonalAgent::USER, 'htm' => 'POST', 'htu' => self::URL, 'iat' => $now, 'jti' => PersonalAgent::jti()];
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     */
    private function unsigned(array $header, array $claims): string
    {
        return Base64Url::encode(json_encode($header, JSON_THROW_ON_ERROR)) . '.' . Base64Url::encode(json_encode($claims, JSON_THROW_ON_ERROR)) . '.';
    }

    private function request(string $jwt): ServerRequest
    {
        return (new ServerRequest('POST', self::URL))->withHeader(SessionJwtVerifier::HEADER, $jwt);
    }

    private function verify(string $jwt, ?string $accessToken = null): VerifiedSessionJwt
    {
        return $this->company->server->sessionVerifier()->verify($this->request($jwt), self::URL, $accessToken);
    }

    private function assertRefused(string $jwt, string $reason, ?string $accessToken = null): void
    {
        $this->expectRefusal($reason, fn () => $this->verify($jwt, $accessToken));
    }

    /** @param \Closure(): mixed $verification */
    private function expectRefusal(string $reason, \Closure $verification): void
    {
        try {
            $verification();
            self::fail('expected invalid_session: ' . $reason);
        } catch (PoppyError $error) {
            self::assertSame('invalid_session', $error->error);
            self::assertSame(400, $error->status, 'Session errors are 400, never the 401 OAuth libraries read as a bad token (5.3)');
            self::assertStringContainsString($reason, $error->getMessage());
        }
    }
}
