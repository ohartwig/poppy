<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Discovery;

use Koh\Poppy\Server\ServerConfiguration;
use Koh\Poppy\Server\TokenEndpoint;

/**
 * The issuer's RFC 8414 metadata (Poppy 1.0, 3.2), and where it is served.
 *
 * `protected_resources` (RFC 9728 §4) is the issuer's half of the two-way
 * check: `https://{domain}` for every domain whose issuer it is, and the
 * resources of services with tokens of their own. `grant_types_supported`
 * says which sign-in types the Company offers — `authorization_code` for
 * Direct Sign-In, the device code grant for Device Sign-In — and always
 * includes `refresh_token`.
 */
final class AuthorizationServerMetadata
{
    /**
     * @param list<string> $dpopAlgorithms
     * @param list<string> $assertionAlgorithms
     *
     * @return array<string, mixed>
     */
    public static function build(ServerConfiguration $configuration, array $dpopAlgorithms, array $assertionAlgorithms): array
    {
        $grants = ['refresh_token'];
        if ($configuration->directSignIn) {
            $grants[] = 'authorization_code';
        }
        if ($configuration->deviceSignIn) {
            $grants[] = TokenEndpoint::GRANT_DEVICE_CODE;
        }

        $resources = $configuration->domainResources();
        foreach ($configuration->apis as $api) {
            if ($api->resource !== null && !in_array($api->resource, $resources, true)) {
                $resources[] = $api->resource;
            }
        }

        $endpoints = $configuration->endpoints;
        $metadata = [
            'issuer' => $configuration->issuer,
            'token_endpoint' => $endpoints->token,
            'revocation_endpoint' => $endpoints->revocation,
            'grant_types_supported' => $grants,
            'token_endpoint_auth_methods_supported' => ['private_key_jwt'],
            'token_endpoint_auth_signing_alg_values_supported' => $assertionAlgorithms,
            'revocation_endpoint_auth_methods_supported' => ['private_key_jwt'],
            'revocation_endpoint_auth_signing_alg_values_supported' => $assertionAlgorithms,
            'dpop_signing_alg_values_supported' => $dpopAlgorithms,
            'client_id_metadata_document_supported' => true,
            'protected_resources' => $resources,
        ];

        if ($configuration->directSignIn) {
            $metadata['authorization_endpoint'] = $endpoints->authorization;
            $metadata['response_types_supported'] = ['code'];
            $metadata['code_challenge_methods_supported'] = ['S256'];
            $metadata['authorization_response_iss_parameter_supported'] = true;
            $metadata['prompt_values_supported'] = ['consent'];
        }
        if ($configuration->deviceSignIn) {
            $metadata['device_authorization_endpoint'] = $endpoints->deviceAuthorization;
        }

        $scopes = $configuration->scopeNames();
        if ($scopes !== []) {
            $metadata['scopes_supported'] = $scopes;
        }

        return $metadata;
    }

    /**
     * RFC 8414 §3.1: the well-known segment goes between the host and the
     * issuer's path — https://shop.example/poppy is described at
     * https://shop.example/.well-known/oauth-authorization-server/poppy.
     */
    public static function url(string $issuer): string
    {
        $parts = parse_url($issuer);
        $path = is_array($parts) ? ($parts['path'] ?? '') : '';
        $authority = substr($issuer, 0, strlen($issuer) - strlen($path));

        return $authority . '/.well-known/oauth-authorization-server' . rtrim($path, '/');
    }

    /** The path below the host, for routing. */
    public static function path(string $issuer): string
    {
        return (string) parse_url(self::url($issuer), PHP_URL_PATH);
    }
}
