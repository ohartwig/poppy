<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Server;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Server\BrowserSessions;
use Koh\Poppy\Server\JoinedBrowser;
use Koh\Poppy\Server\Model\Session;
use Koh\Poppy\Tests\Support\PersonalAgent;
use Koh\Poppy\Tests\Support\TestCompany;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

/** Browser join with an authorized one-time code (Poppy 1.0, section 6 and 10.6). */
final class BrowserSessionsTest extends TestCase
{
    private const ENDPOINT = 'https://shop.example/poppy/browser-session';

    private TestCompany $company;

    private PersonalAgent $agent;

    private BrowserSessions $sessions;

    protected function setUp(): void
    {
        $this->company = new TestCompany();
        $this->agent = new PersonalAgent();
        $this->agent->publish($this->company->http);
        $this->sessions = $this->company->server->browserSessions(self::ENDPOINT);
    }

    public function testThePageHandsOutACodeBoundToThisBrowser(): void
    {
        $page = $this->sessions->page(new ServerRequest('GET', self::ENDPOINT));

        self::assertSame(200, $page->getStatusCode());
        self::assertSame('no-store', $page->getHeaderLine('Cache-Control'));
        self::assertStringContainsString("frame-ancestors 'none'", $page->getHeaderLine('Content-Security-Policy'));
        self::assertSame('same-origin', $page->getHeaderLine('Cross-Origin-Opener-Policy'));
        self::assertMatchesRegularExpression('/^__Host-poppy_join=pj_[A-Za-z0-9_-]{43}; Path=\/; Max-Age=60; Secure; HttpOnly; SameSite=Strict$/', $page->getHeaderLine('Set-Cookie'));
        self::assertStringContainsString('<form method="post" action="/poppy/browser-session">', (string) $page->getBody());
        self::assertMatchesRegularExpression('/name="code" value="bc_[A-Za-z0-9_-]{43}"/', (string) $page->getBody(), 'a code of at least 128 random bits');

        self::assertSame(405, $this->sessions->page(new ServerRequest('POST', self::ENDPOINT))->getStatusCode());
    }

    public function testASignedOutJoin(): void
    {
        [$code, $cookie] = $this->load();

        self::assertSame(204, $this->authorize($code)->getStatusCode());
        $joined = $this->submit($code, $cookie);

        self::assertSame(Session::keyFor($this->agent->clientId, PersonalAgent::SID, PersonalAgent::USER), $joined->sessionKey);
        self::assertFalse($joined->isSignedIn());
        self::assertEquals($joined, $this->sessions->current($joined->joinId));
        self::assertSame('__Host-poppy_join=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict', BrowserSessions::clearJoinCookie());
    }

    public function testASignedInJoinActsForTheAccountUntilSignOut(): void
    {
        $tokens = $this->company->signIn($this->agent, ['orders:read', 'poppy:browser-sign-in']);
        [$code, $cookie] = $this->load();

        self::assertSame(204, $this->authorize($code, TestCompany::text($tokens, 'access_token'))->getStatusCode());
        $joined = $this->submit($code, $cookie);

        self::assertSame('customer-42', $joined->accountId);
        self::assertTrue($joined->hasScope('orders:read'));
        self::assertSame('customer-42', $this->sessions->current($joined->joinId)?->accountId);

        $this->company->server->disconnector()->disconnect('customer-42', $this->agent->clientId);

        $after = $this->sessions->current($joined->joinId);
        self::assertInstanceOf(JoinedBrowser::class, $after, 'the browser stays in the Session');
        self::assertNull($after->accountId, 'but stops acting for the account at sign-out (section 6)');
        self::assertSame([], $after->scopes);
    }

    public function testSigningInNeedsTheBrowserSignInScope(): void
    {
        $tokens = $this->company->signIn($this->agent, ['orders:read']);
        [$code, $cookie] = $this->load();

        $refused = $this->authorize($code, TestCompany::text($tokens, 'access_token'));
        self::assertSame(403, $refused->getStatusCode());
        self::assertStringContainsString('error="insufficient_scope"', $refused->getHeaderLine('WWW-Authenticate'));
        self::assertStringContainsString('scope="poppy:browser-sign-in"', $refused->getHeaderLine('WWW-Authenticate'));

        self::assertSame(204, $this->authorize($code)->getStatusCode(), 'the same code can still be authorized signed out');
        self::assertFalse($this->submit($code, $cookie)->isSignedIn());
    }

    public function testACodeLoadedInAnotherBrowserCannotBeSubmittedHere(): void
    {
        [$code] = $this->load();
        [, $attackerCookie] = $this->load();
        $this->authorize($code);

        $this->assertSubmitFails($code, $attackerCookie, 'not loaded in this browser');
        $this->assertSubmitFails($code, null, 'already used', 'the first submission used the code up');
    }

    public function testACodeIsSubmittedOnce(): void
    {
        [$code, $cookie] = $this->load();
        $this->authorize($code);
        $this->submit($code, $cookie);

        $this->assertSubmitFails($code, $cookie, 'already used');
    }

    public function testAnUnauthorizedOrExpiredCodeFails(): void
    {
        [$code, $cookie] = $this->load();
        $this->assertSubmitFails($code, $cookie, 'not authorized');

        [$late, $lateCookie] = $this->load();
        $this->authorize($late);
        $this->company->clock->advance(60);
        $this->assertSubmitFails($late, $lateCookie, 'expired');

        [$unknown, $unknownCookie] = $this->load();
        $this->assertSubmitFails('bc_unknown', $unknownCookie, 'unknown');
        self::assertNotSame('', $unknown);
    }

    public function testACodeIsAuthorizedOnceAndBeforeItExpires(): void
    {
        [$code] = $this->load();
        self::assertSame(204, $this->authorize($code)->getStatusCode());
        self::assertSame('invalid_request', TestCompany::json($this->authorize($code))['error'], 'only once');

        [$late] = $this->load();
        $this->company->clock->advance(60);
        self::assertSame(400, $this->authorize($late)->getStatusCode());

        self::assertSame('invalid_request', TestCompany::json($this->authorize('bc_unknown'))['error']);
    }

    public function testAuthorizingNeedsAVerifiedSessionAndAJsonBody(): void
    {
        [$code] = $this->load();
        $request = $this->company->request($this->agent, 'POST', $this->sessions->authorizeUrl(), body: '{"code":"' . $code . '"}');

        self::assertSame('invalid_session', TestCompany::json($this->sessions->authorize($request->withoutHeader('Poppy-Session')))['error']);
        self::assertSame('version_unsupported', TestCompany::json($this->sessions->authorize($this->company->request($this->agent, 'POST', $this->sessions->authorizeUrl(), body: '{"code":"' . $code . '"}')->withoutHeader('Poppy-Version')))['error']);
        self::assertSame('invalid_request', TestCompany::json($this->sessions->authorize($this->company->request($this->agent, 'POST', $this->sessions->authorizeUrl(), body: 'code=' . $code)))['error']);
        self::assertSame('invalid_request', TestCompany::json($this->sessions->authorize($this->company->request($this->agent, 'POST', $this->sessions->authorizeUrl(), body: '{"code":5}')))['error']);
        self::assertSame(400, $this->sessions->authorize($this->company->request($this->agent, 'GET', $this->sessions->authorizeUrl()))->getStatusCode());
    }

    public function testAnEndedSessionEndsTheBrowsersTieToIt(): void
    {
        [$code, $cookie] = $this->load();
        $this->authorize($code);
        $joined = $this->submit($code, $cookie);

        $this->company->storage->endSession($joined->sessionKey, $this->company->clock->now());

        self::assertNull($this->sessions->current($joined->joinId));
        self::assertNull($this->sessions->current('bj_unknown'));
    }

    public function testTheTieNeverOutlivesTheSession(): void
    {
        [$code, $cookie] = $this->load();
        $this->authorize($code);
        $joined = $this->submit($code, $cookie);

        self::assertEquals($this->company->storage->findSession($joined->sessionKey)?->expiresAt, $joined->expiresAt);
        $this->company->clock->advance($this->company->configuration->sessionLifetime);
        self::assertNull($this->sessions->current($joined->joinId));
    }

    /** @return array{string, string} the code from the page and the cookie set with it */
    private function load(): array
    {
        $page = $this->sessions->page(new ServerRequest('GET', self::ENDPOINT));
        preg_match('/name="code" value="([^"]+)"/', (string) $page->getBody(), $code);
        preg_match('/^__Host-poppy_join=([^;]+);/', $page->getHeaderLine('Set-Cookie'), $cookie);

        return [$code[1] ?? '', $cookie[1] ?? ''];
    }

    private function authorize(string $code, ?string $accessToken = null): ResponseInterface
    {
        return $this->sessions->authorize($this->company->request($this->agent, 'POST', $this->sessions->authorizeUrl(), $accessToken, body: json_encode(['code' => $code], JSON_THROW_ON_ERROR)));
    }

    private function submit(string $code, ?string $cookie): JoinedBrowser
    {
        $request = (new ServerRequest('POST', self::ENDPOINT))
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new Psr17Factory())->createStream('code=' . rawurlencode($code)));

        return $this->sessions->submit($cookie !== null ? $request->withCookieParams([BrowserSessions::JOIN_COOKIE => $cookie]) : $request);
    }

    private function assertSubmitFails(string $code, ?string $cookie, string $reason, string $message = ''): void
    {
        try {
            $this->submit($code, $cookie);
            self::fail('expected the join to fail: ' . $reason);
        } catch (PoppyError $error) {
            self::assertSame('invalid_request', $error->error);
            self::assertStringContainsString($reason, $error->getMessage(), $message);
        }
    }
}
