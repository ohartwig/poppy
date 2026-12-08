<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Support;

use Koh\Poppy\Client\ListClientPolicy;
use Koh\Poppy\Discovery\Api;
use Koh\Poppy\Discovery\Scope;
use Koh\Poppy\Dpop\TimeSlotNonceSource;
use Koh\Poppy\Http\JsonFetcher;
use Koh\Poppy\Http\PublicAddressGuard;
use Koh\Poppy\PoppyServer;
use Koh\Poppy\Replay\InMemoryReplayGuard;
use Koh\Poppy\Server\Endpoints;
use Koh\Poppy\Server\NoRateLimit;
use Koh\Poppy\Jose\Base64Url;
use Koh\Poppy\Server\RateLimiter;
use Koh\Poppy\Server\Scopes;
use Koh\Poppy\Server\ServerConfiguration;
use Koh\Poppy\Server\Storage\InMemoryStorage;
use Koh\Poppy\Server\Storage\PoppyStorage;
use Koh\Poppy\Replay\ReplayGuard;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/** A Company with every feature on, served from memory. */
final class TestCompany
{
    public const ISSUER = 'https://shop.example/poppy';

    public const MCP = 'https://shop.example/mcp';

    public const DPOP_MCP = 'https://shop.example/mcp-dpop';

    public const OPENAPI = 'https://shop.example/openapi.json';

    public readonly FrozenClock $clock;

    public readonly FakeHttpClient $http;

    public readonly PoppyStorage $storage;

    public readonly ServerConfiguration $configuration;

    public readonly PoppyServer $server;

    /** @param list<string> $blocked */
    public function __construct(array $blocked = [], ?ServerConfiguration $configuration = null, ?RateLimiter $rateLimiter = null, bool $nonces = false, ?PoppyStorage $storage = null, ?ReplayGuard $replayGuard = null, ?FrozenClock $clock = null)
    {
        $this->clock = $clock ?? new FrozenClock();
        $this->http = new FakeHttpClient();
        $this->storage = $storage ?? new InMemoryStorage();
        $this->configuration = $configuration ?? self::configuration();

        $factory = new Psr17Factory();
        $this->server = new PoppyServer(
            $this->configuration,
            $this->storage,
            $replayGuard ?? new InMemoryReplayGuard(),
            new ListClientPolicy(block: $blocked),
            new JsonFetcher($this->http, $factory, new PublicAddressGuard(static fn (): array => ['93.184.216.34'])),
            $this->clock,
            $factory,
            $factory,
            $rateLimiter ?? new NoRateLimit(),
            $nonces ? new TimeSlotNonceSource(str_repeat('n', 32), $this->clock) : null,
        );
    }

    public static function configuration(bool $directSignIn = true, bool $deviceSignIn = true): ServerConfiguration
    {
        return new ServerConfiguration(
            self::ISSUER,
            ['shop.example'],
            Endpoints::below(self::ISSUER),
            scopes: [
                new Scope('orders:read', 'See your orders. Needed to track an order', Scope::CHANGES_NONE, true),
                new Scope('orders:write', 'Return items and change orders', Scope::CHANGES_IRREVERSIBLE, true),
                new Scope('addresses', 'Manage saved shipping addresses'),
                new Scope(Scopes::BROWSER_SIGN_IN, 'Use the website signed in, with the other access you approve'),
            ],
            directSignIn: $directSignIn,
            deviceSignIn: $deviceSignIn,
            deviceScopes: ['orders:read'],
            apis: [
                Api::openApi(self::OPENAPI, 'Orders and returns'),
                Api::mcp(self::MCP, 'Product search', supportsDpop: false),
                Api::mcp(self::DPOP_MCP, 'Product search with DPoP', supportsDpop: true),
            ],
        );
    }

    /** @param array<string, string> $parameters */
    public static function form(string $url, array $parameters, ?string $dpop = null): ServerRequestInterface
    {
        $request = (new ServerRequest('POST', $url))
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new Psr17Factory())->createStream(http_build_query($parameters, '', '&', PHP_QUERY_RFC3986)));

        return $dpop !== null ? $request->withHeader('DPoP', $dpop) : $request;
    }

    /** @return array<string, mixed> */
    public static function json(ResponseInterface $response): array
    {
        $decoded = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
        \assert(is_array($decoded));

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /** @param array<string, mixed> $body */
    public static function text(array $body, string $key): string
    {
        $value = $body[$key] ?? null;
        \assert(is_string($value), $key . ' is not a string');

        return $value;
    }

    /**
     * POSTs to the token endpoint as $agent, with client authentication and a
     * DPoP proof unless $dpop is false.
     *
     * @param array<string, string> $parameters
     */
    public function token(PersonalAgent $agent, array $parameters, bool $dpop = true): ResponseInterface
    {
        $now = $this->clock->now();
        $endpoint = $this->configuration->endpoints->token;

        return $this->server->tokenEndpoint()->handle(self::form(
            $endpoint,
            $parameters + $agent->clientAuthentication(self::ISSUER, $now),
            $dpop ? $agent->dpopProof('POST', $endpoint, $now) : null,
        ));
    }

    /**
     * Direct Sign-In from the authorization request to the token response.
     *
     * @param list<string>          $scopes
     * @param list<string>|null     $approve the scopes the User approves; all requested when null
     * @param array<string, string> $extra   further token request parameters, such as resource
     *
     * @return array<string, mixed>
     */
    public function signIn(PersonalAgent $agent, array $scopes = ['orders:read'], ?array $approve = null, string $account = 'customer-42', array $extra = []): array
    {
        $verifier = str_repeat('v', 43);
        $request = $this->server->directSignIn()->validate([
            'response_type' => 'code',
            'client_id' => $agent->clientId,
            'redirect_uri' => $agent->redirectUri,
            'scope' => implode(' ', $scopes),
            'state' => 'Xq81vR',
            'code_challenge' => Base64Url::encode(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'prompt' => 'consent',
        ]);
        $redirect = $this->server->directSignIn()->approve($request, $account, $approve ?? $scopes);
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);
        \assert(is_string($query['code'] ?? null));

        $response = $this->token($agent, $extra + [
            'grant_type' => 'authorization_code',
            'code' => $query['code'],
            'redirect_uri' => $agent->redirectUri,
            'code_verifier' => $verifier,
        ]);
        \assert($response->getStatusCode() === 200, (string) $response->getBody());

        return self::json($response);
    }

    /**
     * A request to a resource of this Company, carrying the Session header and, if given, the access token.
     *
     * @param array<string, mixed> $claims Session JWT claim overrides
     */
    public function request(PersonalAgent $agent, string $method, string $url, ?string $accessToken = null, string $tokenType = 'DPoP', string $body = '', array $claims = []): ServerRequestInterface
    {
        $request = new ServerRequest($method, $url);
        if ($body !== '') {
            $request = $request->withHeader('Content-Type', 'application/json')->withBody((new Psr17Factory())->createStream($body));
        }

        return $agent->sign($request, self::ISSUER, $this->clock->now(), $accessToken, $tokenType, $claims);
    }
}
