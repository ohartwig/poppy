<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Discovery;

use Koh\Poppy\Server\ServerConfiguration;

/**
 * OAuth 2.0 Protected Resource Metadata (RFC 9728) — how a Personal Agent
 * finds a Company's issuer in Poppy 1.0 (3.2).
 *
 * The domain's own metadata, at `https://{domain}/.well-known/oauth-protected-resource`,
 * has `resource` exactly `https://{domain}` and names the issuer in
 * `authorization_servers`; the issuer confirms the link from its side by
 * listing the domain in `protected_resources`. A service that accepts only
 * tokens issued for it — an MCP server — publishes metadata of its own whose
 * `resource` is its URL (4.5 and section 7).
 *
 * A Company without an issuer serves no metadata here: a 404 says it has none.
 */
final class ProtectedResourceMetadata
{
    public const WELL_KNOWN = '/.well-known/oauth-protected-resource';

    /** @return array<string, mixed> */
    public static function forDomain(string $domain, ServerConfiguration $configuration): array
    {
        return self::build('https://' . strtolower($domain), $configuration);
    }

    /** @return array<string, mixed> */
    public static function forApi(Api $api, ServerConfiguration $configuration): array
    {
        if ($api->resource === null) {
            throw new \InvalidArgumentException('This API uses the default token and has no metadata of its own.');
        }

        return self::build($api->resource, $configuration) + ['bearer_methods_supported' => ['header']];
    }

    /**
     * RFC 9728 §3.1: the well-known segment goes between the host and the
     * resource's path — https://mcp.example/mcp is described at
     * https://mcp.example/.well-known/oauth-protected-resource/mcp.
     */
    public static function url(string $resource): string
    {
        $parts = parse_url($resource);
        $path = is_array($parts) ? ($parts['path'] ?? '') : '';
        $authority = substr($resource, 0, strlen($resource) - strlen($path));

        return $authority . self::WELL_KNOWN . rtrim($path, '/');
    }

    /** @return array<string, mixed> */
    private static function build(string $resource, ServerConfiguration $configuration): array
    {
        $metadata = [
            'resource' => $resource,
            'authorization_servers' => [$configuration->issuer],
        ];

        $scopes = $configuration->scopeNames();
        if ($scopes !== []) {
            $metadata['scopes_supported'] = $scopes;
        }

        return $metadata;
    }
}
