<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Server;

use Koh\Poppy\Jose\Base64Url;
use Koh\Poppy\Server\SignIn\AuthorizationError;
use Koh\Poppy\Server\TokenEndpoint;
use Koh\Poppy\Tests\Support\KeyPair;
use Koh\Poppy\Tests\Support\PersonalAgent;
use Koh\Poppy\Tests\Support\TestCompany;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Direct and Device Sign-In, refresh and access tokens, revocation (Poppy 1.0, section 4). */
final class SignInTest extends TestCase
{
    private TestCompany $company;

    private PersonalAgent $agent;

    protected function setUp(): void
    {
        $this->company = new TestCompany();
        $this->agent = new PersonalAgent();
        $this->agent->publish($this->company->http);
    }

    public function testDirectSignInIssuesARefreshTokenAndAnAccessToken(): void
    {
        [$code, $verifier] = $this->directSignIn(['orders:read', 'orders:write'], approve: ['orders:read']);

        $body = TestCompany::json($this->company->token($this->agent, [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->agent->redirectUri,
            'code_verifier' => $verifier,
        ]));

        self::assertSame('orders:read', $body['scope'], 'the User approved fewer scopes than requested');
        self::assertSame('DPoP', $body['token_type']);
        self::assertSame(3600, $body['expires_in']);
        self::assertStringStartsWith('pat_', TestCompany::text($body, 'access_token'));
        self::assertStringStartsWith('prt_', TestCompany::text($body, 'refresh_token'));
        foreach (['session_id', 'signed_in', 'refresh_token_expires_in'] as $removed) {
            self::assertArrayNotHasKey($removed, $body, $removed . ' is gone since 0.3');
        }
    }

    public function testTheCodeCanBeExchangedOnce(): void
    {
        [$code, $verifier] = $this->directSignIn(['orders:read']);
        $exchange = fn () => $this->company->token($this->agent, [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->agent->redirectUri,
            'code_verifier' => $verifier,
        ]);

        self::assertSame(200, $exchange()->getStatusCode());
        self::assertSame('invalid_grant', TestCompany::json($exchange())['error']);
    }

    public function testAWrongVerifierFails(): void
    {
        [$code] = $this->directSignIn(['orders:read']);

        $response = $this->company->token($this->agent, [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->agent->redirectUri,
            'code_verifier' => str_repeat('a', 43),
        ]);

        self::assertSame('invalid_grant', TestCompany::json($response)['error']);
    }

    public function testRefreshGetsAnotherAccessTokenAndCanNarrowScopes(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent, ['orders:read', 'orders:write']), 'refresh_token');

        $narrow = TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh, 'scope' => 'orders:read']));
        self::assertSame('orders:read', $narrow['scope']);
        self::assertArrayNotHasKey('refresh_token', $narrow, 'the refresh token is not replaced');

        $all = TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh]));
        self::assertSame('orders:read orders:write', $all['scope']);

        $wider = TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh, 'scope' => 'addresses']));
        self::assertSame('invalid_scope', $wider['error'], 'never more than the sign-in granted');
    }

    public function testARefreshTokenIsBoundToTheDpopKeyOfItsSignIn(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent), 'refresh_token');
        $endpoint = $this->company->configuration->endpoints->token;
        $now = $this->company->clock->now();
        $parameters = ['grant_type' => 'refresh_token', 'refresh_token' => $refresh];

        $otherKey = $this->company->server->tokenEndpoint()->handle(TestCompany::form($endpoint, $parameters + $this->agent->clientAuthentication(TestCompany::ISSUER, $now), $this->agent->dpopProof('POST', $endpoint, $now, key: KeyPair::ec())));
        self::assertSame('invalid_grant', TestCompany::json($otherKey)['error'], 'a copied refresh token is useless without the key (4.4)');

        // Even for a Bearer token, which needs no proof, the refresh must prove the key.
        $bearerWithoutProof = $this->company->token($this->agent, $parameters + ['resource' => TestCompany::MCP], dpop: false);
        self::assertSame('invalid_grant', TestCompany::json($bearerWithoutProof)['error']);

        $bearerWithProof = TestCompany::json($this->company->token($this->agent, $parameters + ['resource' => TestCompany::MCP]));
        self::assertSame('Bearer', $bearerWithProof['token_type']);

        self::assertSame(200, $this->company->token($this->agent, $parameters)->getStatusCode());
    }

    public function testADefaultTokenNeedsADpopProof(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent), 'refresh_token');

        self::assertSame('invalid_dpop_proof', TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh], dpop: false))['error']);
    }

    public function testOneSignInCoversEveryResource(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent), 'refresh_token');
        self::assertSame('Bearer', $this->refreshWith($refresh, ['resource' => TestCompany::MCP])['token_type'], 'an MCP server without DPoP gets a Bearer token');
        self::assertSame('DPoP', $this->refreshWith($refresh, ['resource' => TestCompany::DPOP_MCP])['token_type']);
        self::assertSame('DPoP', $this->refreshWith($refresh, ['resource' => 'https://shop.example'])['token_type'], 'naming the domain gets the default token (4.5)');
        self::assertSame('invalid_target', $this->refreshWith($refresh, ['resource' => 'https://elsewhere.example/mcp'])['error']);
    }

    public function testARefreshTokenIsUselessToAnotherAgent(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent), 'refresh_token');
        $thief = new PersonalAgent('https://thief.example/agent.json', 'https://thief.example/jwks.json', 'https://thief.example/cb');
        $thief->publish($this->company->http);
        $thief->dpopKey = $this->agent->dpopKey;

        self::assertSame('invalid_grant', TestCompany::json($this->company->token($thief, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh]))['error']);
    }

    public function testRevocationSignsOutAndAnswers200ForAnyToken(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent), 'refresh_token');
        $revoke = fn (string $token): int => $this->company->server->revocationEndpoint()->handle(TestCompany::form(
            $this->company->configuration->endpoints->revocation,
            ['token' => $token, 'token_type_hint' => 'refresh_token'] + $this->agent->clientAuthentication(TestCompany::ISSUER, $this->company->clock->now()),
        ))->getStatusCode();

        self::assertSame(200, $revoke($refresh));
        self::assertSame('invalid_grant', TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh]))['error']);
        self::assertSame(200, $revoke('prt_unknown'), 'RFC 7009 §2.2');
        self::assertSame([], $this->company->server->disconnector()->connections('customer-42'));
    }

    public function testDisconnectingRevokesEveryTokenAndPendingSignIn(): void
    {
        $refresh = TestCompany::text($this->company->signIn($this->agent), 'refresh_token');
        [$code, $verifier] = $this->directSignIn(['orders:read'], account: 'customer-42');
        self::assertArrayHasKey($this->agent->clientId, $this->company->server->disconnector()->connections('customer-42'));

        $this->company->server->disconnector()->disconnect('customer-42', $this->agent->clientId);

        self::assertSame('invalid_grant', TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh]))['error']);
        self::assertSame('invalid_grant', TestCompany::json($this->company->token($this->agent, ['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => $this->agent->redirectUri, 'code_verifier' => $verifier]))['error'], 'an approved sign-in not yet exchanged is withdrawn');
    }

    public function testClientAssertionsSignedWithPs384AreAccepted(): void
    {
        $blind = new PersonalAgent('https://blind.example/agent.json', 'https://blind.example/jwks.json', 'https://blind.example/cb', KeyPair::pss(kid: 'blind'));
        $blind->publish($this->company->http);

        self::assertSame(200, $this->company->token($blind, ['grant_type' => 'refresh_token', 'refresh_token' => TestCompany::text($this->company->signIn($blind), 'refresh_token')])->getStatusCode());
        self::assertSame(['ES256', 'PS384', 'ES384', 'RS256', 'EdDSA', 'Ed25519'], $this->company->server->metadata()['token_endpoint_auth_signing_alg_values_supported']);
    }

    /** @return iterable<string, array{array<string, mixed>, array<string, mixed>}> */
    public static function brokenClientAssertions(): iterable
    {
        $now = (new \DateTimeImmutable('2026-10-27 12:00:00 UTC'))->getTimestamp();
        yield 'aud is the token endpoint' => [['aud' => TestCompany::ISSUER . '/token'], []];
        yield 'aud is an array' => [['aud' => [TestCompany::ISSUER]], []];
        yield 'aud is another issuer' => [['aud' => 'https://other.example'], []];
        yield 'lasts longer than five minutes' => [['iat' => $now, 'exp' => $now + 301], []];
        yield 'expired' => [['iat' => $now - 400, 'exp' => $now - 100], []];
        yield 'without jti' => [['jti' => null], []];
        yield 'sub is not the client' => [['sub' => 'someone'], []];
        yield 'typed as a Session JWT' => [[], ['typ' => 'poppy-session+jwt']];
        yield 'typed as a delegation' => [[], ['typ' => 'poppy-delegation+jwt']];
        yield 'typed as a DPoP proof' => [[], ['typ' => 'dpop+jwt']];
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    #[DataProvider('brokenClientAssertions')]
    public function testBrokenClientAssertionsAreInvalidClient(array $claims, array $header): void
    {
        $endpoint = $this->company->configuration->endpoints->token;
        $now = $this->company->clock->now();
        $response = $this->company->server->tokenEndpoint()->handle(TestCompany::form(
            $endpoint,
            ['grant_type' => 'refresh_token', 'refresh_token' => 'prt_x'] + $this->agent->clientAuthentication(TestCompany::ISSUER, $now, $claims, $header),
            $this->agent->dpopProof('POST', $endpoint, $now),
        ));

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('invalid_client', TestCompany::json($response)['error']);
    }

    public function testAReplayedOrUnsignedClientAssertionIsInvalidClient(): void
    {
        $now = $this->company->clock->now();
        $authentication = $this->agent->clientAuthentication(TestCompany::ISSUER, $now);

        self::assertSame('invalid_grant', $this->refreshAs($authentication, $now)['error'], 'the assertion itself was fine');
        self::assertSame('invalid_client', $this->refreshAs($authentication, $now)['error'], 'a reused jti is refused');

        [$header, $payload] = explode('.', $this->agent->clientAuthentication(TestCompany::ISSUER, $now)['client_assertion']);
        $none = Base64Url::encode('{"alg":"none"}') . '.' . $payload . '.';
        self::assertSame('invalid_client', $this->refreshAs(['client_assertion' => $none] + $authentication, $now)['error']);
        $hmac = Base64Url::encode('{"alg":"HS256"}') . '.' . $payload . '.' . Base64Url::encode(hash_hmac('sha256', 'x', 'k', true));
        self::assertSame('invalid_client', $this->refreshAs(['client_assertion' => $hmac] + $authentication, $now)['error']);
        self::assertNotSame('', $header);
    }

    public function testPromptConsentIsRecorded(): void
    {
        $signIn = $this->company->server->directSignIn();
        $request = $signIn->validate($this->authorizationQuery(['orders:read'], 'x', ['prompt' => 'login consent']));
        self::assertTrue($request->promptConsent);
        self::assertTrue($signIn->restore($request->toArray())->promptConsent);
        self::assertFalse($signIn->validate($this->authorizationQuery(['orders:read'], 'x'))->promptConsent);
    }

    public function testLoopbackRedirectUrisMatchWithAnyPort(): void
    {
        $agent = new PersonalAgent('https://desktop.example/agent.json', 'https://desktop.example/jwks.json', 'http://127.0.0.1/callback');
        $agent->publish($this->company->http);

        $request = $this->company->server->directSignIn()->validate(['redirect_uri' => 'http://127.0.0.1:53021/callback', 'client_id' => $agent->clientId] + $this->authorizationQuery(['orders:read'], 'x'));
        self::assertSame('http://127.0.0.1:53021/callback', $request->redirectUri);

        $this->expectException(AuthorizationError::class);
        $this->company->server->directSignIn()->validate(['redirect_uri' => 'http://127.0.0.1:53021/other', 'client_id' => $agent->clientId] + $this->authorizationQuery(['orders:read'], 'x'));
    }

    public function testDeviceSignIn(): void
    {
        $now = $this->company->clock->now();

        $start = $this->company->server->deviceAuthorizationEndpoint()->handle(TestCompany::form(
            $this->company->configuration->endpoints->deviceAuthorization,
            ['scope' => 'orders:read'] + $this->agent->clientAuthentication(TestCompany::ISSUER, $now),
        ));
        self::assertSame(200, $start->getStatusCode(), (string) $start->getBody());
        $device = TestCompany::json($start);
        self::assertMatchesRegularExpression('/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/', TestCompany::text($device, 'user_code'));
        self::assertStringStartsWith('https://shop.example/poppy/device?user_code=', TestCompany::text($device, 'verification_uri_complete'));

        $poll = fn () => TestCompany::json($this->company->token($this->agent, [
            'grant_type' => TokenEndpoint::GRANT_DEVICE_CODE,
            'device_code' => TestCompany::text($device, 'device_code'),
        ]));

        self::assertSame('authorization_pending', $poll()['error']);
        self::assertSame('slow_down', $poll()['error'], 'polled again without waiting the interval');

        $this->company->clock->advance(11);
        $verification = $this->company->server->deviceVerification();
        $found = $verification->find(strtolower(str_replace('-', ' ', TestCompany::text($device, 'user_code'))));
        self::assertNotNull($found, 'the code is found however the User types it');
        [$authorization, $client] = $found;
        self::assertSame('Example Agent', $client->displayName());

        $verification->approve($authorization, 'account-A', ['orders:read']);

        $tokens = $poll();
        self::assertSame('orders:read', $tokens['scope']);
        self::assertArrayHasKey('refresh_token', $tokens);

        self::assertSame('invalid_grant', $poll()['error'], 'a device code is exchanged once');
    }

    public function testDeviceSignInDeclined(): void
    {
        $device = TestCompany::json($this->company->server->deviceAuthorizationEndpoint()->handle(TestCompany::form(
            $this->company->configuration->endpoints->deviceAuthorization,
            ['scope' => 'orders:read'] + $this->agent->clientAuthentication(TestCompany::ISSUER, $this->company->clock->now()),
        )));

        $found = $this->company->server->deviceVerification()->find(TestCompany::text($device, 'user_code'));
        self::assertNotNull($found);
        $this->company->server->deviceVerification()->deny($found[0]);

        $response = TestCompany::json($this->company->token($this->agent, [
            'grant_type' => TokenEndpoint::GRANT_DEVICE_CODE,
            'device_code' => TestCompany::text($device, 'device_code'),
        ]));
        self::assertSame('access_denied', $response['error']);
    }

    public function testDeviceScopesAreLimitedToTheDeviceType(): void
    {
        $response = $this->company->server->deviceAuthorizationEndpoint()->handle(TestCompany::form(
            $this->company->configuration->endpoints->deviceAuthorization,
            ['scope' => 'orders:write'] + $this->agent->clientAuthentication(TestCompany::ISSUER, $this->company->clock->now()),
        ));

        self::assertSame('invalid_scope', TestCompany::json($response)['error']);
    }

    public function testAnUnregisteredRedirectUriIsShownNotRedirected(): void
    {
        try {
            $this->company->server->directSignIn()->validate($this->authorizationQuery(['orders:read'], 'x', ['redirect_uri' => 'https://agent.example/elsewhere']));
            self::fail('expected an error');
        } catch (AuthorizationError $error) {
            self::assertFalse($error->isRedirect());
        }
    }

    public function testErrorsAfterTheRedirectUriIsVerifiedGoBackWithIss(): void
    {
        try {
            $this->company->server->directSignIn()->validate($this->authorizationQuery(['orders:read'], 'x', ['code_challenge_method' => 'plain']));
            self::fail('expected an error');
        } catch (AuthorizationError $error) {
            self::assertTrue($error->isRedirect());
            self::assertStringContainsString('iss=' . rawurlencode(TestCompany::ISSUER), (string) $error->redirectUrl);
            self::assertStringContainsString('state=st', (string) $error->redirectUrl);
        }
    }

    public function testARestoredRequestIsValidatedAgain(): void
    {
        $signIn = $this->company->server->directSignIn();
        $request = $signIn->validate($this->authorizationQuery(['orders:read'], 'x'));

        $restored = $signIn->restore($request->toArray());

        self::assertSame($request->toArray(), $restored->toArray());
    }

    /**
     * @param list<string> $scopes
     * @param list<string>|null $approve
     *
     * @return array{string, string} code and verifier
     */
    private function directSignIn(array $scopes, ?array $approve = null, string $account = 'customer-42'): array
    {
        $verifier = Base64Url::encode(random_bytes(32));
        $signIn = $this->company->server->directSignIn();
        $request = $signIn->validate($this->authorizationQuery($scopes, $verifier));
        $redirect = $signIn->approve($request, $account, $approve ?? $scopes);

        self::assertStringStartsWith($this->agent->redirectUri . '?', $redirect);
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);
        self::assertSame(TestCompany::ISSUER, $query['iss'] ?? null, 'RFC 9207 iss in the redirect');
        self::assertSame('st', $query['state'] ?? null);
        self::assertIsString($query['code'] ?? null);

        return [$query['code'], $verifier];
    }

    /**
     * @param array<string, string> $extra
     *
     * @return array<string, mixed>
     */
    private function refreshWith(string $refresh, array $extra): array
    {
        return TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => $refresh] + $extra));
    }

    /**
     * @param array<string, string> $authentication
     *
     * @return array<string, mixed>
     */
    private function refreshAs(array $authentication, \DateTimeImmutable $now): array
    {
        $endpoint = $this->company->configuration->endpoints->token;

        return TestCompany::json($this->company->server->tokenEndpoint()->handle(TestCompany::form($endpoint, ['grant_type' => 'refresh_token', 'refresh_token' => 'prt_x'] + $authentication, $this->agent->dpopProof('POST', $endpoint, $now))));
    }

    /**
     * @param list<string>          $scopes
     * @param array<string, string> $overrides
     *
     * @return array<string, string>
     */
    private function authorizationQuery(array $scopes, string $verifier, array $overrides = []): array
    {
        return $overrides + [
            'response_type' => 'code',
            'client_id' => $this->agent->clientId,
            'redirect_uri' => $this->agent->redirectUri,
            'scope' => implode(' ', $scopes),
            'state' => 'st',
            'code_challenge' => Base64Url::encode(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ];
    }
}
