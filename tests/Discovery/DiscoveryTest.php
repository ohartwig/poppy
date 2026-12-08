<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Discovery;

use Koh\Poppy\Discovery\Api;
use Koh\Poppy\Discovery\AuthorizationServerMetadata;
use Koh\Poppy\Discovery\PoppyDocument;
use Koh\Poppy\Discovery\ProtectedResourceMetadata;
use Koh\Poppy\Discovery\Scope;
use Koh\Poppy\Server\Endpoints;
use Koh\Poppy\Server\ServerConfiguration;
use Koh\Poppy\Tests\Support\TestCompany;
use PHPUnit\Framework\TestCase;

/** `poppy.json`, the issuer's metadata and the domain's protected resource metadata (Poppy 1.0, section 3). */
final class DiscoveryTest extends TestCase
{
    public function testAWebsiteOnlyDocumentWithoutAnIssuer(): void
    {
        $document = new PoppyDocument('Example Shop', 'Shop.Example');

        self::assertSame('{"protocol_version":"1.0","organization":{"name":"Example Shop","domain":"shop.example"},"web":{}}', json_encode($document->toArray(), JSON_THROW_ON_ERROR));
        self::assertSame('https://shop.example', $document->identifier(), 'without an issuer the identifier is the domain (3.2)');
    }

    public function testAFullDocument(): void
    {
        $configuration = TestCompany::configuration();
        $document = new PoppyDocument(
            'Example Shop',
            'shop.example',
            $configuration,
            $configuration->apis,
            browserSessionEndpoint: 'https://shop.example/poppy/browser-session',
            tasksEndpoint: 'https://shop.example/poppy/tasks',
            logoUri: 'https://shop.example/logo.png',
        );
        $body = $document->toArray();

        self::assertSame('1.0', $body['protocol_version']);
        self::assertSame(['name' => 'Example Shop', 'domain' => 'shop.example', 'logo_uri' => 'https://shop.example/logo.png'], $body['organization']);
        self::assertSame(TestCompany::ISSUER, $document->identifier());
        self::assertSame([
            'issuer' => TestCompany::ISSUER,
            'scopes' => [
                'orders:read' => 'See your orders. Needed to track an order',
                'orders:write' => 'Return items and change orders',
                'addresses' => 'Manage saved shipping addresses',
                'poppy:browser-sign-in' => 'Use the website signed in, with the other access you approve',
            ],
            'scope_hints' => [
                'orders:read' => ['changes' => 'none', 'personal_data' => true],
                'orders:write' => ['changes' => 'irreversible', 'personal_data' => true],
            ],
        ], $body['auth']);
        self::assertSame(['browser_session_endpoint' => 'https://shop.example/poppy/browser-session'], $body['web']);
        self::assertSame(['endpoint' => 'https://shop.example/poppy/tasks'], $body['tasks']);
        self::assertArrayNotHasKey('feedback', $body, 'feedback.endpoint moved to the tasks response in 0.4');
        self::assertSame([['type' => 'openapi', 'url' => TestCompany::OPENAPI, 'description' => 'Orders and returns'], ['type' => 'mcp', 'url' => TestCompany::MCP, 'description' => 'Product search'], ['type' => 'mcp', 'url' => TestCompany::DPOP_MCP, 'description' => 'Product search with DPoP']], $body['apis'], 'no resource in an apis entry since 0.3');
        self::assertStringNotContainsString('"direct"', $document->toJson());
        self::assertStringNotContainsString('custom_scopes', $document->toJson());
    }

    public function testACompanyWithoutSignInSaysAuthDisabled(): void
    {
        $document = new PoppyDocument('Example Shop', 'shop.example', TestCompany::configuration(false, false));

        self::assertSame(['issuer' => TestCompany::ISSUER, 'disabled' => true], array_intersect_key((array) $document->toArray()['auth'], ['issuer' => 1, 'disabled' => 1]));
    }

    public function testWebDisabledAndUnscoped(): void
    {
        $configuration = TestCompany::configuration();
        $disabled = new PoppyDocument('Example Shop', 'shop.example', $configuration, $configuration->apis, web: false, webDisabled: true);
        self::assertSame(['disabled' => true], $disabled->toArray()['web']);

        $unscoped = new PoppyDocument('Example Shop', 'shop.example', $configuration, browserSessionEndpoint: 'https://shop.example/poppy/browser-session', webUnscoped: true);
        self::assertSame(['browser_session_endpoint' => 'https://shop.example/poppy/browser-session', 'unscoped' => true], $unscoped->toArray()['web']);
    }

    /** @return iterable<string, array{\Closure(): PoppyDocument}> */
    public static function invalid(): iterable
    {
        $configuration = TestCompany::configuration();
        $withoutBrowserScope = new ServerConfiguration(TestCompany::ISSUER, ['shop.example'], Endpoints::below(TestCompany::ISSUER), [new Scope('orders:read', 'See orders')], directSignIn: true);
        yield 'a domain the issuer does not list' => [static fn () => new PoppyDocument('Example Shop', 'other.example', $configuration)];
        yield 'a domain with a path' => [static fn () => new PoppyDocument('Example Shop', 'shop.example/x')];
        yield 'no name' => [static fn () => new PoppyDocument(' ', 'shop.example')];
        yield 'nothing to offer' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', web: false)];
        yield 'web.disabled with a browser-session endpoint' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', $configuration, $configuration->apis, browserSessionEndpoint: 'https://shop.example/b', webDisabled: true)];
        yield 'web.disabled without apis' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', $configuration, webDisabled: true)];
        yield 'web.unscoped without a browser-session endpoint' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', $configuration, webUnscoped: true)];
        yield 'a browser-session endpoint outside web' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', $configuration, $configuration->apis, web: false, browserSessionEndpoint: 'https://shop.example/b')];
        yield 'browser join with sign-in but no poppy:browser-sign-in' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', $withoutBrowserScope, browserSessionEndpoint: 'https://shop.example/b')];
        yield 'a URL that is not HTTPS' => [static fn () => new PoppyDocument('Example Shop', 'shop.example', $configuration, tasksEndpoint: 'http://shop.example/tasks')];
    }

    /** @param \Closure(): PoppyDocument $build */
    #[\PHPUnit\Framework\Attributes\DataProvider('invalid')]
    public function testRefusesADocumentAPersonalAgentMustRefuse(\Closure $build): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $build();
    }

    public function testMetadataBindsTheIssuerToItsDomainsAndAdvertisesTheGrants(): void
    {
        $company = new TestCompany();
        $metadata = $company->server->metadata();

        self::assertSame(TestCompany::ISSUER, $metadata['issuer']);
        self::assertSame(['https://shop.example', TestCompany::MCP, TestCompany::DPOP_MCP], $metadata['protected_resources']);
        self::assertArrayNotHasKey('poppy_domains', $metadata, 'replaced by protected_resources in 0.3');
        self::assertSame(['refresh_token', 'authorization_code', 'urn:ietf:params:oauth:grant-type:device_code'], $metadata['grant_types_supported']);
        self::assertSame(['orders:read', 'orders:write', 'addresses', 'poppy:browser-sign-in'], $metadata['scopes_supported']);
        self::assertSame(['consent'], $metadata['prompt_values_supported']);
        self::assertTrue($metadata['authorization_response_iss_parameter_supported']);
        self::assertSame(['ES256', 'PS384', 'ES384', 'RS256', 'EdDSA', 'Ed25519'], $metadata['token_endpoint_auth_signing_alg_values_supported']);
    }

    public function testSignedOutOnlyMetadataHasNoSignInEndpoints(): void
    {
        $metadata = (new TestCompany(configuration: TestCompany::configuration(false, false)))->server->metadata();

        self::assertSame(['refresh_token'], $metadata['grant_types_supported']);
        self::assertArrayNotHasKey('authorization_endpoint', $metadata);
        self::assertArrayNotHasKey('device_authorization_endpoint', $metadata);
    }

    public function testTheDomainsProtectedResourceMetadataNamesTheIssuer(): void
    {
        $company = new TestCompany();

        self::assertSame([
            'resource' => 'https://shop.example',
            'authorization_servers' => [TestCompany::ISSUER],
            'scopes_supported' => ['orders:read', 'orders:write', 'addresses', 'poppy:browser-sign-in'],
        ], $company->server->protectedResourceMetadata('Shop.Example'));

        $mcp = ProtectedResourceMetadata::forApi(Api::mcp(TestCompany::MCP, 'Product search', false), $company->configuration);
        self::assertSame(TestCompany::MCP, $mcp['resource'], 'an MCP server\'s resource is its url (section 7)');
        self::assertSame(['header'], $mcp['bearer_methods_supported']);

        $this->expectException(\InvalidArgumentException::class);
        $company->server->protectedResourceMetadata('other.example');
    }

    public function testAnApiWithoutAResourceHasNoMetadataOfItsOwn(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        ProtectedResourceMetadata::forApi(Api::openApi(TestCompany::OPENAPI, 'Orders'), TestCompany::configuration());
    }

    public function testTheMetadataUrlsFollowTheirRfcs(): void
    {
        self::assertSame('https://shop.example/.well-known/oauth-authorization-server/poppy', AuthorizationServerMetadata::url('https://shop.example/poppy'));
        self::assertSame('https://shop.example/.well-known/oauth-authorization-server', AuthorizationServerMetadata::url('https://shop.example'));
        self::assertSame('/.well-known/oauth-authorization-server/poppy', AuthorizationServerMetadata::path('https://shop.example/poppy'));
        self::assertSame('https://shop.example/.well-known/oauth-protected-resource/mcp', ProtectedResourceMetadata::url('https://shop.example/mcp'));
        self::assertSame('https://shop.example/.well-known/oauth-protected-resource', ProtectedResourceMetadata::url('https://shop.example'));
    }

    public function testScopesNeedADescriptionAndBothHintsOrNone(): void
    {
        $scope = new Scope('orders:read', ' See orders ', Scope::CHANGES_NONE, false);
        self::assertTrue($scope->hasHints());
        self::assertSame(['changes' => 'none', 'personal_data' => false], $scope->hints());
        self::assertNull((new Scope('a', 'b'))->hints());
        self::assertFalse((new Scope('a', 'b'))->hasHints());

        foreach ([
            static fn () => new Scope('bad scope', 'x'),
            static fn () => new Scope('a', ''),
            static fn () => new Scope('a', str_repeat('x', 501)),
            static fn () => new Scope('a', 'x', Scope::CHANGES_NONE),
            static fn () => new Scope('a', 'x', null, true),
            static fn () => new Scope('a', 'x', 'sometimes', true),
        ] as $build) {
            try {
                $build();
                self::fail('expected an invalid scope');
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
