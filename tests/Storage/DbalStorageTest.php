<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Storage;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Schema\Schema;
use Koh\Poppy\Feedback\FeedbackReport;
use Koh\Poppy\Jose\Base64Url;
use Koh\Poppy\Resource\SessionContext;
use Koh\Poppy\Server\Model\AuthorizationCode;
use Koh\Poppy\Server\Model\DeviceAuthorization;
use Koh\Poppy\Server\Model\DeviceStatus;
use Koh\Poppy\Server\Model\Session;
use Koh\Poppy\Storage\Dbal\DbalFeedbackSink;
use Koh\Poppy\Storage\Dbal\DbalReplayGuard;
use Koh\Poppy\Storage\Dbal\DbalStorage;
use Koh\Poppy\Storage\Dbal\PoppySchema;
use Koh\Poppy\Tests\Support\FrozenClock;
use Koh\Poppy\Tests\Support\PersonalAgent;
use Koh\Poppy\Tests\Support\TestCompany;
use PHPUnit\Framework\TestCase;

/** The DBAL storage under the real protocol flows, on SQLite. */
final class DbalStorageTest extends TestCase
{
    private const PREFIX = 'test_poppy_';

    private Connection $connection;

    private FrozenClock $clock;

    private TestCompany $company;

    private PersonalAgent $agent;

    protected function setUp(): void
    {
        $this->connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]);
        $schema = new Schema();
        PoppySchema::addTo($schema, self::PREFIX);
        foreach ($schema->toSql($this->connection->getDatabasePlatform()) as $sql) {
            $this->connection->executeStatement($sql);
        }

        $this->clock = new FrozenClock();
        $this->company = new TestCompany(
            storage: new DbalStorage($this->connection, self::PREFIX),
            replayGuard: new DbalReplayGuard($this->connection, $this->clock, self::PREFIX),
            clock: $this->clock,
        );
        $this->agent = new PersonalAgent();
        $this->agent->publish($this->company->http);
    }

    public function testTheSchemaHasEveryTable(): void
    {
        $tables = $this->connection->createSchemaManager()->listTableNames();
        sort($tables);
        $expected = PoppySchema::tableNames(self::PREFIX);
        sort($expected);

        self::assertSame($expected, $tables);
    }

    public function testTheProtocolFlowsRoundTripThroughTheDatabase(): void
    {
        $tokens = $this->company->signIn($this->agent, ['orders:read', 'poppy:browser-sign-in']);
        $access = TestCompany::text($tokens, 'access_token');
        $url = 'https://shop.example/api/orders';
        $guard = $this->company->server->resourceGuard();

        $signedIn = $guard->authenticate($this->company->request($this->agent, 'GET', $url, $access), $url);
        self::assertSame('customer-42', $signedIn->accountId);
        self::assertSame(['orders:read', 'poppy:browser-sign-in'], $signedIn->scopes);
        self::assertSame($signedIn->sessionKey, $guard->authenticate($this->company->request($this->agent, 'GET', $url), $url)->sessionKey, 'the started Session is found again');

        $refresh = TestCompany::json($this->company->token($this->agent, ['grant_type' => 'refresh_token', 'refresh_token' => TestCompany::text($tokens, 'refresh_token'), 'scope' => 'orders:read']));
        self::assertSame('orders:read', $refresh['scope']);

        $other = TestCompany::text($this->company->signIn($this->agent, account: 'customer-7'), 'access_token');
        try {
            $guard->authenticate($this->company->request($this->agent, 'GET', $url, $other), $url);
            self::fail('a second account ends the Session');
        } catch (\Koh\Poppy\Exception\PoppyError $error) {
            self::assertSame('session_ended', $error->error);
        }

        $sessions = $this->company->server->browserSessions('https://shop.example/poppy/browser-session');
        $page = $sessions->page(new \Nyholm\Psr7\ServerRequest('GET', 'https://shop.example/poppy/browser-session'));
        self::assertSame(1, preg_match('/name="code" value="([^"]+)"/', (string) $page->getBody(), $code));
        self::assertSame(1, preg_match('/^__Host-poppy_join=([^;]+);/', $page->getHeaderLine('Set-Cookie'), $cookie));
        $authorized = $sessions->authorize($this->company->request($this->agent, 'POST', $sessions->authorizeUrl(), $access, body: json_encode(['code' => $code[1] ?? ''], JSON_THROW_ON_ERROR), claims: ['sid' => 'browser_session']));
        self::assertSame(204, $authorized->getStatusCode(), (string) $authorized->getBody());
        $joined = $sessions->submit((new \Nyholm\Psr7\ServerRequest('POST', 'https://shop.example/poppy/browser-session'))
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new \Nyholm\Psr7\Factory\Psr17Factory())->createStream('code=' . ($code[1] ?? '')))
            ->withCookieParams(['__Host-poppy_join' => $cookie[1] ?? '']));
        self::assertSame('customer-42', $joined->accountId);

        $this->company->server->disconnector()->disconnect('customer-42', $this->agent->clientId);
        self::assertNull($sessions->current($joined->joinId)?->accountId);
    }

    public function testReplayedSessionJwtsAreRefusedThroughTheDatabase(): void
    {
        $url = 'https://shop.example/api/orders';
        $request = $this->company->request($this->agent, 'GET', $url);
        $guard = $this->company->server->resourceGuard();
        $guard->authenticate($request, $url);

        $this->expectException(\Koh\Poppy\Exception\PoppyError::class);
        $this->expectExceptionMessage('already used');
        $guard->authenticate($request, $url);
    }

    public function testTheReplayGuardTakesOverOnlyExpiredIds(): void
    {
        $guard = new DbalReplayGuard($this->connection, $this->clock, self::PREFIX);
        $soon = $this->clock->now()->modify('+60 seconds');

        self::assertTrue($guard->claim('scope', 'id', $soon));
        self::assertFalse($guard->claim('scope', 'id', $soon));
        self::assertTrue($guard->claim('other-scope', 'id', $soon));

        $this->clock->advance(61);
        self::assertTrue($guard->claim('scope', 'id', $this->clock->now()->modify('+60 seconds')), 'an expired id may be used again');
        self::assertFalse($guard->claim('scope', 'id', $soon));

        $guard->purgeExpired($this->clock->now()->modify('+1 day'));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM ' . self::PREFIX . 'replay'));
    }

    public function testCodesAndDeviceApprovalsAreHandedOutOnce(): void
    {
        $storage = new DbalStorage($this->connection, self::PREFIX);
        $expires = $this->clock->now()->modify('+60 seconds');

        $storage->saveAuthorizationCode(new AuthorizationCode('h1', 'c', 'https://a.example/cb', 'ch', 'acc', ['orders:read'], $expires));
        $code = $storage->consumeAuthorizationCode('h1');
        self::assertNotNull($code);
        self::assertSame(['orders:read'], $code->scopes);
        self::assertSame('https://a.example/cb', $code->redirectUri);
        self::assertNull($storage->consumeAuthorizationCode('h1'));

        $device = new DeviceAuthorization('d1', 'BCDF-GHJK', 'c', ['orders:read'], $expires, 5);
        $storage->saveDeviceAuthorization($device);
        self::assertNull($storage->consumeApprovedDeviceAuthorization('d1'), 'pending is not approved');

        $storage->recordDevicePoll('d1', $this->clock->now(), 10);
        self::assertTrue($storage->approveDeviceAuthorization('d1', 'acc', ['orders:read']));
        self::assertSame('d1', $storage->findDeviceAuthorizationByUserCode('BCDF-GHJK')?->deviceCodeHash);

        $taken = $storage->consumeApprovedDeviceAuthorization('d1');
        self::assertNotNull($taken);
        self::assertSame('acc', $taken->accountId);
        self::assertSame(['orders:read'], $taken->grantedScopes);
        self::assertNull($storage->consumeApprovedDeviceAuthorization('d1'));
        self::assertSame(DeviceStatus::Consumed, $storage->findDeviceAuthorization('d1')?->status);
    }

    public function testSessionsStartOnceAndKeepTheirAccount(): void
    {
        $storage = new DbalStorage($this->connection, self::PREFIX);
        $now = $this->clock->now();
        $session = new Session('k1', 'https://agent.example/agent.json', 'sid', 'usr', 'agt', $now, $now->modify('+1 day'));

        self::assertSame($session, $storage->startSession($session));
        $raced = $storage->startSession(new Session('k1', 'https://agent.example/agent.json', 'sid', 'usr', null, $now, $now->modify('+2 days')));
        self::assertSame('agt', $raced->agentId, 'the second start gets the stored Session, never overwrites it');

        self::assertTrue($storage->bindSessionAccount('k1', 'acc-A'));
        self::assertTrue($storage->bindSessionAccount('k1', 'acc-A'), 'the same account again is fine');
        self::assertFalse($storage->bindSessionAccount('k1', 'acc-B'));
        self::assertFalse($storage->bindSessionAccount('unknown', 'acc-A'));
        self::assertSame('acc-A', $storage->findSession('k1')?->accountId);

        $storage->endSession('k1', $now);
        $storage->endSession('k1', $now->modify('+1 hour'));
        self::assertEquals($now, $storage->findSession('k1')?->endedAt, 'ending twice keeps the first time');
    }

    public function testPurgeRemovesExpiredRecordsOnly(): void
    {
        $storage = new DbalStorage($this->connection, self::PREFIX);
        $now = $this->clock->now();
        $storage->startSession(new Session('old', 'c', 's1', 'u', null, $now, $now->modify('+1 second')));
        $storage->startSession(new Session('new', 'c', 's2', 'u', null, $now, $now->modify('+1 day')));

        $storage->purgeExpired($now->modify('+1 hour'));

        self::assertNull($storage->findSession('old'));
        self::assertNotNull($storage->findSession('new'));
    }

    public function testUpgradingA02InstallationAddsWhatIsMissingAndDropsNothing(): void
    {
        $connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]);
        $connection->executeStatement('CREATE TABLE up_session (id VARCHAR(64) NOT NULL, client_id VARCHAR(512) NOT NULL, user_id VARCHAR(255) NOT NULL, account_id VARCHAR(191) DEFAULT NULL, account_token_id VARCHAR(64) DEFAULT NULL, scopes VARCHAR(1024) DEFAULT \'\' NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(id))');
        $connection->executeStatement('CREATE TABLE up_account_token (id VARCHAR(64) NOT NULL, hash CHAR(64) NOT NULL, client_id VARCHAR(512) NOT NULL, user_id VARCHAR(255) NOT NULL, account_id VARCHAR(191) NOT NULL, scopes VARCHAR(1024) DEFAULT \'\' NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER DEFAULT NULL, revoked_at INTEGER DEFAULT NULL, PRIMARY KEY(id))');
        $connection->insert('up_session', ['id' => 'ses_old', 'client_id' => 'c', 'user_id' => 'u', 'account_token_id' => 'act_1', 'scopes' => 'orders:read', 'created_at' => 1, 'expires_at' => 2000000000]);
        $connection->insert('up_account_token', ['id' => 'act_1', 'hash' => str_repeat('a', 64), 'client_id' => 'c', 'user_id' => 'u', 'account_id' => 'acc', 'scopes' => 'orders:read', 'issued_at' => 1]);

        foreach (PoppySchema::upgradeSql($connection, 'up_') as $sql) {
            $connection->executeStatement($sql);
        }

        $tables = $connection->createSchemaManager()->listTableNames();
        sort($tables);
        $expected = PoppySchema::tableNames('up_');
        sort($expected);
        self::assertSame($expected, $tables);
        self::assertSame([], PoppySchema::upgradeSql($connection, 'up_'), 'nothing left to do');

        $storage = new DbalStorage($connection, 'up_');
        self::assertNull($storage->findSession('ses_old'), 'a 0.2 Session has no sid and is never found');
        self::assertSame('orders:read', $connection->fetchOne('SELECT scopes FROM up_session WHERE id = ?', ['ses_old']), 'no data was dropped');
        $token = $storage->findRefreshTokenByHash(str_repeat('a', 64));
        self::assertNotNull($token, 'a refresh token issued under 0.2 keeps working');
        self::assertNull($token->jkt);
        self::assertSame('acc', $token->accountId);
    }

    public function testFeedbackIsStoredAndReadBack(): void
    {
        $sink = new DbalFeedbackSink($this->connection, self::PREFIX);
        $context = new SessionContext(str_repeat('k', 64), 'sid', 'https://agent.example/agent.json', 'usr_1', null);

        $sink->record(FeedbackReport::fromJson('{"task":"Gift card","description":"No field."}'), $context, $this->clock->now());
        $sink->record(FeedbackReport::fromJson('{"task":"Second","description":"Later."}'), $context, $this->clock->now()->modify('+1 minute'));

        $latest = $sink->latest(10);
        self::assertCount(2, $latest);
        self::assertSame('Second', $latest[0]['task']);
        self::assertSame('https://agent.example/agent.json', $latest[1]['client_id']);
        self::assertFalse($latest[1]['signed_in']);
        self::assertSame($this->clock->now()->getTimestamp(), $latest[1]['received_at']->getTimestamp());
        self::assertCount(1, $sink->latest(1));
    }
}
