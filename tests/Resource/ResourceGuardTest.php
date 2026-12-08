<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Resource;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Resource\SessionContext;
use Koh\Poppy\Server\Model\Session;
use Koh\Poppy\Session\ProtocolVersion;
use Koh\Poppy\Tests\Support\KeyPair;
use Koh\Poppy\Tests\Support\PersonalAgent;
use Koh\Poppy\Tests\Support\TestCompany;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

/** A request at an API (Poppy 1.0, 3.4, 4.5, 5.3–5.5 and section 7). */
final class ResourceGuardTest extends TestCase
{
    private const API = 'https://shop.example/api/orders';

    private TestCompany $company;

    private PersonalAgent $agent;

    protected function setUp(): void
    {
        $this->company = new TestCompany();
        $this->agent = new PersonalAgent();
        $this->agent->publish($this->company->http);
    }

    public function testASignedOutRequestStartsASessionAndTheNextContinuesIt(): void
    {
        $first = $this->authenticate($this->company->request($this->agent, 'GET', self::API));
        $second = $this->authenticate($this->company->request($this->agent, 'GET', self::API));

        self::assertSame(Session::keyFor($this->agent->clientId, PersonalAgent::SID, PersonalAgent::USER), $first->sessionKey);
        self::assertSame($first->sessionKey, $second->sessionKey);
        self::assertSame(PersonalAgent::SID, $first->sid);
        self::assertSame(PersonalAgent::USER, $first->userId);
        self::assertFalse($first->isSignedIn());
        self::assertSame([], $first->scopes);
        self::assertNotNull($this->company->storage->findSession($first->sessionKey));
    }

    public function testASessionIsNamedByClientSidAndUser(): void
    {
        $one = $this->authenticate($this->company->request($this->agent, 'GET', self::API));
        $otherUser = $this->authenticate($this->company->request($this->agent, 'GET', self::API, claims: ['sub' => 'usr_other']));
        $otherSid = $this->authenticate($this->company->request($this->agent, 'GET', self::API, claims: ['sid' => 'another_sid']));

        self::assertNotSame($one->sessionKey, $otherUser->sessionKey, 'a known sid with another User ID names a different Session (5.3)');
        self::assertNotSame($one->sessionKey, $otherSid->sessionKey);
    }

    public function testVersionAndSessionHeaderAreRequired(): void
    {
        $request = $this->company->request($this->agent, 'GET', self::API);

        $this->assertError('version_unsupported', 400, $request->withoutHeader(ProtocolVersion::HEADER));
        $this->assertError('version_unsupported', 400, $request->withHeader(ProtocolVersion::HEADER, '0.2'));
        $this->assertError('invalid_session', 400, $request->withoutHeader('Poppy-Session'));
    }

    public function testASignedInRequestCarriesTheAccountAndScopes(): void
    {
        $tokens = $this->company->signIn($this->agent, ['orders:read', 'addresses']);
        $context = $this->authenticate($this->company->request($this->agent, 'POST', self::API, TestCompany::text($tokens, 'access_token')));

        self::assertTrue($context->isSignedIn());
        self::assertSame('customer-42', $context->accountId);
        self::assertSame(['orders:read', 'addresses'], $context->scopes);
        self::assertNotNull($context->refreshTokenId);
        self::assertSame('customer-42', $context->requireScopes('orders:read'));
    }

    public function testScopesAreEnforced(): void
    {
        $tokens = $this->company->signIn($this->agent, ['orders:read']);
        $signedIn = $this->authenticate($this->company->request($this->agent, 'POST', self::API, TestCompany::text($tokens, 'access_token')));
        $signedOut = $this->authenticate($this->company->request($this->agent, 'POST', self::API, claims: ['sid' => 'signed_out']));

        $this->assertThrows('insufficient_scope', 403, static fn () => $signedIn->requireScopes('orders:read', 'orders:write'));
        try {
            $signedOut->requireScopes('orders:write');
            self::fail('a signed-out request has no account');
        } catch (PoppyError $error) {
            self::assertSame(401, $error->status);
            self::assertFalse($error->hasCode(), 'a challenge without an error code (section 7)');
            self::assertSame('orders:write', $error->extra['scope']);
        }
    }

    public function testDpopTokensNeedTheirProofAndScheme(): void
    {
        $token = TestCompany::text($this->company->signIn($this->agent), 'access_token');
        $request = fn (): ServerRequestInterface => $this->company->request($this->agent, 'GET', self::API, $token);

        $this->assertError('invalid_dpop_proof', 401, $request()->withoutHeader('DPoP'));
        $this->assertError('invalid_token', 401, $request()->withHeader('Authorization', 'Bearer ' . $token));
        $this->assertError('invalid_dpop_proof', 401, $request()->withHeader('DPoP', $this->agent->dpopProof('GET', self::API, $this->company->clock->now(), $token, key: KeyPair::ec())));
    }

    public function testATokenWorksOnlyAtItsResource(): void
    {
        $bearer = TestCompany::text($this->company->signIn($this->agent, extra: ['resource' => TestCompany::MCP]), 'access_token');
        $default = TestCompany::text($this->company->signIn($this->agent), 'access_token');

        $context = $this->company->server->resourceGuard()->authenticate($this->company->request($this->agent, 'POST', TestCompany::MCP, $bearer, 'Bearer'), TestCompany::MCP, TestCompany::MCP);
        self::assertSame('customer-42', $context->accountId);

        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'POST', self::API, $bearer, 'Bearer'), 'a Bearer token for an MCP server is refused elsewhere');
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'POST', TestCompany::DPOP_MCP, $bearer, 'Bearer'), resource: TestCompany::DPOP_MCP);
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'POST', TestCompany::MCP, $default), resource: TestCompany::MCP);
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'POST', TestCompany::MCP, $bearer, 'DPoP'), resource: TestCompany::MCP);
    }

    public function testUnknownExpiredAndMalformedTokensAreInvalidToken(): void
    {
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'GET', self::API, 'pat_unknown'));
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'GET', self::API)->withHeader('Authorization', 'Basic abc'));
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'GET', self::API)->withAddedHeader('Authorization', 'DPoP a')->withAddedHeader('Authorization', 'DPoP b'));

        $token = TestCompany::text($this->company->signIn($this->agent), 'access_token');
        $this->company->clock->advance(3600);
        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'GET', self::API, $token));
    }

    public function testRevokingTheRefreshTokenEndsItsAccessTokensAtOnce(): void
    {
        $tokens = $this->company->signIn($this->agent);
        $access = TestCompany::text($tokens, 'access_token');
        $this->authenticate($this->company->request($this->agent, 'GET', self::API, $access));

        $revoke = $this->company->server->revocationEndpoint()->handle(TestCompany::form(
            $this->company->configuration->endpoints->revocation,
            ['token' => TestCompany::text($tokens, 'refresh_token'), 'token_type_hint' => 'refresh_token'] + $this->agent->clientAuthentication(TestCompany::ISSUER, $this->company->clock->now()),
        ));
        self::assertSame(200, $revoke->getStatusCode());

        $this->assertError('invalid_token', 401, $this->company->request($this->agent, 'GET', self::API, $access));
        self::assertFalse($this->authenticate($this->company->request($this->agent, 'GET', self::API))->isSignedIn(), 'the Session continues signed out (5.5)');
    }

    public function testATokenIssuedToAnotherClientIsRefused(): void
    {
        $other = new PersonalAgent('https://other.example/agent.json', 'https://other.example/jwks.json', 'https://other.example/cb');
        $other->publish($this->company->http);
        $token = TestCompany::text($this->company->signIn($other), 'access_token');
        $this->agent->dpopKey = $other->dpopKey;

        $this->assertError('invalid_session', 400, $this->company->request($this->agent, 'GET', self::API, $token));
    }

    public function testASecondAccountEndsTheSession(): void
    {
        $first = TestCompany::text($this->company->signIn($this->agent, account: 'customer-42'), 'access_token');
        $second = TestCompany::text($this->company->signIn($this->agent, account: 'customer-7'), 'access_token');

        $this->authenticate($this->company->request($this->agent, 'GET', self::API, $first));
        $this->assertError('session_ended', 400, $this->company->request($this->agent, 'GET', self::API, $second));
        $this->assertError('session_ended', 400, $this->company->request($this->agent, 'GET', self::API), 'an ended Session stays ended (5.5)');

        $fresh = $this->authenticate($this->company->request($this->agent, 'GET', self::API, $second, claims: ['sid' => 'new_session']));
        self::assertSame('customer-7', $fresh->accountId, 'a new Session takes the other account');
    }

    public function testAnEndedOrExpiredSessionIsSessionEnded(): void
    {
        $context = $this->authenticate($this->company->request($this->agent, 'GET', self::API));
        $this->company->storage->endSession($context->sessionKey, $this->company->clock->now());
        $this->assertError('session_ended', 400, $this->company->request($this->agent, 'GET', self::API));

        $other = $this->authenticate($this->company->request($this->agent, 'GET', self::API, claims: ['sid' => 'second']));
        $this->company->clock->advance($this->company->configuration->sessionLifetime);
        $this->assertError('session_ended', 400, $this->company->request($this->agent, 'GET', self::API, claims: ['sid' => 'second']));
        self::assertNotSame($context->sessionKey, $other->sessionKey);
    }

    public function testTheAgentIdIsFixedWhenTheSessionStarts(): void
    {
        $context = $this->authenticate($this->company->request($this->agent, 'GET', self::API, claims: ['agent_id' => 'agt_travel']));
        self::assertSame('agt_travel', $context->agentId);

        $this->assertError('invalid_session', 400, $this->company->request($this->agent, 'GET', self::API, claims: ['agent_id' => 'agt_shopping']));
        $this->assertError('invalid_session', 400, $this->company->request($this->agent, 'GET', self::API));
    }

    private function authenticate(ServerRequestInterface $request, ?string $resource = null): SessionContext
    {
        $url = (string) $request->getUri();

        return $this->company->server->resourceGuard()->authenticate($request, $url, $resource);
    }

    private function assertError(string $code, int $status, ServerRequestInterface $request, string $message = '', ?string $resource = null): void
    {
        $this->assertThrows($code, $status, fn () => $this->authenticate($request, $resource), $message);
    }

    /** @param \Closure(): mixed $call */
    private function assertThrows(string $code, int $status, \Closure $call, string $message = ''): void
    {
        try {
            $call();
            self::fail('expected ' . $code . ($message !== '' ? ': ' . $message : ''));
        } catch (PoppyError $error) {
            self::assertSame($code, $error->error, $message . ' — ' . $error->getMessage());
            self::assertSame($status, $error->status);
        }
    }
}
