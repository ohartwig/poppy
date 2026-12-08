<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Discovery;

use Koh\Poppy\Http\Url;
use Koh\Poppy\Server\Scopes;
use Koh\Poppy\Server\ServerConfiguration;
use Koh\Poppy\Session\ProtocolVersion;

/**
 * `/.well-known/poppy.json` (Poppy 1.0, section 3).
 *
 * Built from what is actually running, never from wishes: `auth` appears only
 * with a server configuration behind it, the browser-session and tasks
 * endpoints only when the integration serves them. Without a server the
 * Company offers signed-out Sessions only, and its identifier is
 * `https://{organization.domain}` (3.2).
 *
 * The rules the specification puts on combinations are checked here, so an
 * integration cannot publish a document a Personal Agent must refuse:
 *
 * - `organization.domain` is a domain the issuer lists in
 *   `protected_resources`;
 * - `web.disabled` lists no `browser_session_endpoint` and needs `apis`;
 * - `web.unscoped` needs a `browser_session_endpoint`;
 * - a browser-session endpoint with sign-in needs `poppy:browser-sign-in`
 *   among the Company's scopes (section 6).
 */
final readonly class PoppyDocument
{
    public const PROTOCOL_VERSION = ProtocolVersion::CURRENT;

    /** @param list<Api> $apis */
    public function __construct(
        private string $organizationName,
        private string $organizationDomain,
        private ?ServerConfiguration $server = null,
        private array $apis = [],
        private bool $web = true,
        private ?string $browserSessionEndpoint = null,
        private ?string $tasksEndpoint = null,
        private ?string $logoUri = null,
        private bool $webDisabled = false,
        private bool $webUnscoped = false,
    ) {
        if (trim($organizationName) === '' || $organizationDomain === '' || Url::host('https://' . $organizationDomain) !== strtolower($organizationDomain)) {
            throw new \InvalidArgumentException('The organization needs a name and a bare host name as its domain.');
        }
        foreach ([$browserSessionEndpoint, $tasksEndpoint, $logoUri] as $url) {
            if ($url !== null && !Url::isHttps($url)) {
                throw new \InvalidArgumentException('Every URL in poppy.json must be HTTPS.');
            }
        }

        if ($server !== null && !in_array(strtolower($organizationDomain), array_map('strtolower', $server->domains), true)) {
            throw new \InvalidArgumentException('The issuer must list this domain in protected_resources.');
        }

        $hasWeb = $web || $webDisabled;
        if (!$hasWeb && $apis === []) {
            throw new \InvalidArgumentException('poppy.json needs at least one of agent, apis or web.');
        }
        if ($webDisabled && ($browserSessionEndpoint !== null || $apis === [])) {
            throw new \InvalidArgumentException('web.disabled lists no browser_session_endpoint and needs apis.');
        }
        if ($webUnscoped && $browserSessionEndpoint === null) {
            throw new \InvalidArgumentException('web.unscoped needs a browser_session_endpoint.');
        }
        if ($browserSessionEndpoint !== null && !$hasWeb) {
            throw new \InvalidArgumentException('A browser_session_endpoint belongs in web.');
        }
        if ($browserSessionEndpoint !== null && $server !== null && $server->offersSignIn() && $server->scope(Scopes::BROWSER_SIGN_IN) === null) {
            throw new \InvalidArgumentException('A Company that lists browser_session_endpoint and offers sign-in supports poppy:browser-sign-in.');
        }
    }

    /** The Company's identifier: its issuer, or `https://{organization.domain}` without one (3.2). */
    public function identifier(): string
    {
        return $this->server !== null ? $this->server->issuer : 'https://' . strtolower($this->organizationDomain);
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $organization = ['name' => trim($this->organizationName), 'domain' => strtolower($this->organizationDomain)];
        if ($this->logoUri !== null) {
            $organization['logo_uri'] = $this->logoUri;
        }

        $document = [
            'protocol_version' => self::PROTOCOL_VERSION,
            'organization' => $organization,
        ];

        if ($this->server !== null) {
            $auth = ['issuer' => $this->server->issuer];
            if (!$this->server->offersSignIn()) {
                $auth['disabled'] = true;
            }

            $descriptions = [];
            $hints = [];
            foreach ($this->server->scopes as $scope) {
                $descriptions[$scope->name] = trim($scope->description);
                $scopeHints = $scope->hints();
                if ($scopeHints !== null) {
                    $hints[$scope->name] = $scopeHints;
                }
            }
            if ($descriptions !== []) {
                $auth['scopes'] = $descriptions;
            }
            if ($hints !== []) {
                $auth['scope_hints'] = $hints;
            }
            $document['auth'] = $auth;
        }

        if ($this->webDisabled) {
            $document['web'] = ['disabled' => true];
        } elseif ($this->web) {
            $web = [];
            if ($this->browserSessionEndpoint !== null) {
                $web['browser_session_endpoint'] = $this->browserSessionEndpoint;
            }
            if ($this->webUnscoped) {
                $web['unscoped'] = true;
            }
            // An empty object, not an empty list: `web` is an object in the specification.
            $document['web'] = $web !== [] ? $web : new \stdClass();
        }

        if ($this->tasksEndpoint !== null) {
            $document['tasks'] = ['endpoint' => $this->tasksEndpoint];
        }

        if ($this->apis !== []) {
            $document['apis'] = array_map(static fn (Api $api): array => $api->toArray(), $this->apis);
        }

        return $document;
    }

    public function toJson(): string
    {
        return json_encode($this->toArray(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
    }
}
