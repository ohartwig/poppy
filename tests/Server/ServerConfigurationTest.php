<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Server;

use Koh\Poppy\Discovery\Api;
use Koh\Poppy\Discovery\Scope;
use Koh\Poppy\Server\Endpoints;
use Koh\Poppy\Server\ServerConfiguration;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ServerConfigurationTest extends TestCase
{
    private const ISSUER = 'https://shop.example/poppy';

    public function testDefaults(): void
    {
        $configuration = new ServerConfiguration(self::ISSUER, ['shop.example'], Endpoints::below(self::ISSUER));

        self::assertSame(3600, $configuration->accessTokenTtl);
        self::assertSame(86400, $configuration->sessionLifetime);
        self::assertSame(7776000, $configuration->refreshTokenTtl);
        self::assertSame(120, $configuration->authorizationCodeTtl);
        self::assertSame(600, $configuration->deviceCodeTtl);
        self::assertSame(5, $configuration->deviceInterval);
        self::assertFalse($configuration->offersSignIn());
        self::assertSame([], $configuration->directScopes());
        self::assertSame([], $configuration->deviceScopes());
        self::assertSame(['https://shop.example'], $configuration->domainResources());
    }

    public function testEndpointsBelowTheIssuer(): void
    {
        $endpoints = Endpoints::below(self::ISSUER);

        self::assertSame('https://shop.example/poppy/token', $endpoints->token);
        self::assertSame('https://shop.example/poppy/revoke', $endpoints->revocation);
        self::assertSame('https://shop.example/poppy/authorize', $endpoints->authorization);
        self::assertSame('https://shop.example/poppy/device_authorization', $endpoints->deviceAuthorization);
        self::assertSame('https://shop.example/poppy/device', $endpoints->deviceVerification);
    }

    public function testAnEndpointMustBeHttps(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Endpoints('https://a.example/t', 'https://a.example/r', 'http://a.example/a', 'https://a.example/d', 'https://a.example/v');
    }

    public function testScopesAndApis(): void
    {
        $mcp = Api::mcp('https://shop.example/mcp', 'Search', supportsDpop: false);
        $configuration = new ServerConfiguration(
            self::ISSUER,
            ['shop.example', 'Shop.Example.co.uk'],
            Endpoints::below(self::ISSUER),
            scopes: [new Scope('orders:read', 'Orders'), new Scope('addresses', 'Addresses')],
            directSignIn: true,
            deviceSignIn: true,
            deviceScopes: ['orders:read'],
            apis: [Api::openApi('https://shop.example/openapi.json', 'Orders'), $mcp],
        );

        self::assertSame(['orders:read', 'addresses'], $configuration->scopeNames());
        self::assertSame(['orders:read', 'addresses'], $configuration->directScopes());
        self::assertSame(['orders:read'], $configuration->deviceScopes());
        self::assertSame('Addresses', $configuration->scope('addresses')?->description);
        self::assertNull($configuration->scope('poppy:read'));
        self::assertTrue($configuration->offersSignIn());
        self::assertSame(['https://shop.example', 'https://shop.example.co.uk'], $configuration->domainResources());
        self::assertSame($mcp, $configuration->apiForResource('https://shop.example/mcp'));
        self::assertNull($configuration->apiForResource('https://shop.example/openapi.json'), 'an OpenAPI API without resource is not a resource');
    }

    public function testDeviceSignInGrantsEveryScopeUnlessNarrowed(): void
    {
        $configuration = new ServerConfiguration(self::ISSUER, ['shop.example'], Endpoints::below(self::ISSUER), [new Scope('a', 'A'), new Scope('b', 'B')], deviceSignIn: true);

        self::assertSame(['a', 'b'], $configuration->deviceScopes());
        self::assertSame([], $configuration->directScopes());
    }

    /** @return iterable<string, array{\Closure(): ServerConfiguration}> */
    public static function invalid(): iterable
    {
        $e = Endpoints::below(self::ISSUER);
        yield 'http issuer' => [static fn () => new ServerConfiguration('http://shop.example/poppy', ['shop.example'], $e)];
        yield 'issuer with query' => [static fn () => new ServerConfiguration('https://shop.example/poppy?x=1', ['shop.example'], $e)];
        yield 'issuer with trailing slash' => [static fn () => new ServerConfiguration('https://shop.example/poppy/', ['shop.example'], $e)];
        yield 'no domain' => [static fn () => new ServerConfiguration(self::ISSUER, [], $e)];
        yield 'a domain with a path' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example/x'], $e)];
        yield 'a scope described twice' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, [new Scope('a', 'A'), new Scope('a', 'B')])];
        yield 'sign-in without scopes' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, directSignIn: true)];
        yield 'device grants an undescribed scope' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, [new Scope('a', 'A')], deviceSignIn: true, deviceScopes: ['orders'])];
        yield 'access token too short' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, accessTokenTtl: 59)];
        yield 'access token too long' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, accessTokenTtl: 86401)];
        yield 'session shorter than a minute' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, sessionLifetime: 59)];
        yield 'code too short' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, authorizationCodeTtl: 29)];
        yield 'code too long' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, authorizationCodeTtl: 601)];
    }

    /** @param \Closure(): ServerConfiguration $build */
    #[DataProvider('invalid')]
    public function testRefusesInvalidConfiguration(\Closure $build): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $build();
    }

    /** @return iterable<string, array{\Closure(): ServerConfiguration}> */
    public static function boundaries(): iterable
    {
        $e = Endpoints::below(self::ISSUER);
        yield 'shortest access token' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, accessTokenTtl: 60)];
        yield 'longest access token' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, accessTokenTtl: 86400)];
        yield 'shortest session' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, sessionLifetime: 60)];
        yield 'shortest code' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, authorizationCodeTtl: 30)];
        yield 'longest code' => [static fn () => new ServerConfiguration(self::ISSUER, ['shop.example'], $e, authorizationCodeTtl: 600)];
        yield 'issuer without path' => [static fn () => new ServerConfiguration('https://shop.example', ['shop.example'], $e)];
    }

    /** @param \Closure(): ServerConfiguration $build */
    #[DataProvider('boundaries')]
    public function testAcceptsTheBoundaries(\Closure $build): void
    {
        self::assertInstanceOf(ServerConfiguration::class, $build());
    }
}
