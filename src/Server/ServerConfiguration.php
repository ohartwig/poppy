<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server;

use Koh\Poppy\Discovery\Api;
use Koh\Poppy\Discovery\Scope;
use Koh\Poppy\Http\Url;

/**
 * Everything the authorization server needs to know about one Company.
 *
 * One configuration is one issuer, and one issuer is one Company (Poppy 1.0,
 * 3.2): a provider hosting several Companies builds one configuration each,
 * never one shared, or the Companies' User IDs and refresh tokens become
 * interchangeable. The issuer is also the Company's identifier, the audience
 * of every Session JWT.
 *
 * The scopes are the Company's own (4.7): their names, descriptions and
 * hints. Direct and Device Sign-In are switched on separately, and both grant
 * from those scopes; `deviceScopes` can narrow what Device Sign-In, the
 * cross-device flow, may grant. With both off, the Company offers signed-out
 * Sessions only and `poppy.json` says `auth.disabled` (3.2).
 */
final readonly class ServerConfiguration
{
    /** @var list<Scope> */
    public array $scopes;

    /**
     * @param list<string>      $domains      every domain whose poppy.json selects this issuer
     * @param list<Scope>       $scopes       the scopes Personal Agents can request
     * @param list<string>|null $deviceScopes the scopes Device Sign-In may grant; null for all of them
     * @param list<Api>         $apis
     */
    public function __construct(
        public string $issuer,
        public array $domains,
        public Endpoints $endpoints,
        array $scopes = [],
        public bool $directSignIn = false,
        public bool $deviceSignIn = false,
        public ?array $deviceScopes = null,
        public array $apis = [],
        public int $accessTokenTtl = 3600,
        public int $sessionLifetime = 86400,
        public ?int $refreshTokenTtl = 7776000,
        public int $authorizationCodeTtl = 120,
        public int $deviceCodeTtl = 600,
        public int $deviceInterval = 5,
    ) {
        if (!Url::isHttps($issuer) || parse_url($issuer, PHP_URL_QUERY) !== null || str_ends_with($issuer, '/')) {
            throw new \InvalidArgumentException('The issuer must be an HTTPS URL without query, fragment or trailing slash.');
        }
        if ($domains === []) {
            throw new \InvalidArgumentException('At least one domain must select this issuer.');
        }
        foreach ($domains as $domain) {
            if (Url::host('https://' . $domain) !== strtolower($domain)) {
                throw new \InvalidArgumentException('Domains are bare host names.');
            }
        }

        $byName = [];
        foreach ($scopes as $scope) {
            if (isset($byName[$scope->name])) {
                throw new \InvalidArgumentException('Each scope is described once.');
            }
            $byName[$scope->name] = $scope;
        }
        $this->scopes = array_values($byName);

        if (($directSignIn || $deviceSignIn) && $byName === []) {
            throw new \InvalidArgumentException('Sign-in needs at least one scope to grant.');
        }
        foreach ($deviceScopes ?? [] as $scope) {
            if (!isset($byName[$scope])) {
                throw new \InvalidArgumentException('Device Sign-In can grant only scopes the Company describes.');
            }
        }
        if ($accessTokenTtl < 60 || $accessTokenTtl > 86400) {
            throw new \InvalidArgumentException('Access tokens should last hours, not days: 60 to 86400 seconds.');
        }
        if ($sessionLifetime < 60) {
            throw new \InvalidArgumentException('A Session lasts at least a minute.');
        }
        if ($authorizationCodeTtl < 30 || $authorizationCodeTtl > 600) {
            throw new \InvalidArgumentException('Authorization codes live 30 to 600 seconds.');
        }
    }

    /** @return list<string> */
    public function scopeNames(): array
    {
        return array_map(static fn (Scope $scope): string => $scope->name, $this->scopes);
    }

    public function scope(string $name): ?Scope
    {
        foreach ($this->scopes as $scope) {
            if ($scope->name === $name) {
                return $scope;
            }
        }

        return null;
    }

    public function offersSignIn(): bool
    {
        return $this->directSignIn || $this->deviceSignIn;
    }

    /** @return list<string> the scopes Direct Sign-In can grant */
    public function directScopes(): array
    {
        return $this->directSignIn ? $this->scopeNames() : [];
    }

    /** @return list<string> the scopes Device Sign-In can grant */
    public function deviceScopes(): array
    {
        if (!$this->deviceSignIn) {
            return [];
        }

        return $this->deviceScopes ?? $this->scopeNames();
    }

    /** @return list<string> `https://{domain}` for every domain, the resources of the default token (4.5) */
    public function domainResources(): array
    {
        return array_map(static fn (string $domain): string => 'https://' . strtolower($domain), $this->domains);
    }

    /** The API a `resource` parameter names, or null when it names none of them. */
    public function apiForResource(string $resource): ?Api
    {
        foreach ($this->apis as $api) {
            if ($api->resource !== null && $api->resource === $resource) {
                return $api;
            }
        }

        return null;
    }
}
