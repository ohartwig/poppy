<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Support;

use Koh\Poppy\Server\Model\AccessToken;
use Koh\Poppy\Server\Model\AuthorizationCode;
use Koh\Poppy\Server\Model\BrowserJoin;
use Koh\Poppy\Server\Model\DeviceAuthorization;
use Koh\Poppy\Server\Model\RefreshToken;
use Koh\Poppy\Server\Model\Session;
use Koh\Poppy\Server\Storage\PoppyStorage;

/**
 * Lets a test run a second request between the read and the write of a first.
 *
 * Arm it with afterNextDeviceRead() or afterNextSessionRead(): the next
 * findDeviceAuthorization() or findSession() reads the record, then runs the
 * callback, then returns what it read — which by then is stale, exactly as it
 * is for a request that lost a race.
 */
final class InterleavingStorage implements PoppyStorage
{
    private ?\Closure $afterDeviceRead = null;

    private ?\Closure $afterSessionRead = null;

    public function __construct(private readonly PoppyStorage $inner) {}

    /** @param \Closure(): void $concurrentRequest */
    public function afterNextDeviceRead(\Closure $concurrentRequest): void
    {
        $this->afterDeviceRead = $concurrentRequest;
    }

    /** @param \Closure(): void $concurrentRequest */
    public function afterNextSessionRead(\Closure $concurrentRequest): void
    {
        $this->afterSessionRead = $concurrentRequest;
    }

    public function findDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization
    {
        $authorization = $this->inner->findDeviceAuthorization($deviceCodeHash);

        $concurrentRequest = $this->afterDeviceRead;
        $this->afterDeviceRead = null;
        if ($concurrentRequest !== null) {
            $concurrentRequest();
        }

        return $authorization;
    }

    public function findSession(string $key): ?Session
    {
        $session = $this->inner->findSession($key);

        $concurrentRequest = $this->afterSessionRead;
        $this->afterSessionRead = null;
        if ($concurrentRequest !== null) {
            $concurrentRequest();
        }

        return $session;
    }

    public function startSession(Session $session): Session
    {
        return $this->inner->startSession($session);
    }

    public function bindSessionAccount(string $key, string $accountId): bool
    {
        return $this->inner->bindSessionAccount($key, $accountId);
    }

    public function endSession(string $key, \DateTimeImmutable $at): void
    {
        $this->inner->endSession($key, $at);
    }

    public function saveRefreshToken(RefreshToken $token): void
    {
        $this->inner->saveRefreshToken($token);
    }

    public function findRefreshTokenByHash(string $hash): ?RefreshToken
    {
        return $this->inner->findRefreshTokenByHash($hash);
    }

    public function findRefreshToken(string $id): ?RefreshToken
    {
        return $this->inner->findRefreshToken($id);
    }

    public function findRefreshTokensForAccount(string $accountId): array
    {
        return $this->inner->findRefreshTokensForAccount($accountId);
    }

    public function saveAccessToken(AccessToken $token): void
    {
        $this->inner->saveAccessToken($token);
    }

    public function findAccessTokenByHash(string $hash): ?AccessToken
    {
        return $this->inner->findAccessTokenByHash($hash);
    }

    public function saveAuthorizationCode(AuthorizationCode $code): void
    {
        $this->inner->saveAuthorizationCode($code);
    }

    public function consumeAuthorizationCode(string $hash): ?AuthorizationCode
    {
        return $this->inner->consumeAuthorizationCode($hash);
    }

    public function saveDeviceAuthorization(DeviceAuthorization $authorization): void
    {
        $this->inner->saveDeviceAuthorization($authorization);
    }

    public function findDeviceAuthorizationByUserCode(string $userCode): ?DeviceAuthorization
    {
        return $this->inner->findDeviceAuthorizationByUserCode($userCode);
    }

    public function recordDevicePoll(string $deviceCodeHash, \DateTimeImmutable $at, int $interval): void
    {
        $this->inner->recordDevicePoll($deviceCodeHash, $at, $interval);
    }

    public function approveDeviceAuthorization(string $deviceCodeHash, string $accountId, array $grantedScopes): bool
    {
        return $this->inner->approveDeviceAuthorization($deviceCodeHash, $accountId, $grantedScopes);
    }

    public function denyDeviceAuthorization(string $deviceCodeHash): bool
    {
        return $this->inner->denyDeviceAuthorization($deviceCodeHash);
    }

    public function consumeApprovedDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization
    {
        return $this->inner->consumeApprovedDeviceAuthorization($deviceCodeHash);
    }

    public function cancelApprovedSignIns(string $accountId, string $clientId): void
    {
        $this->inner->cancelApprovedSignIns($accountId, $clientId);
    }

    public function saveBrowserJoin(BrowserJoin $join): void
    {
        $this->inner->saveBrowserJoin($join);
    }

    public function findBrowserJoinByCode(string $codeHash): ?BrowserJoin
    {
        return $this->inner->findBrowserJoinByCode($codeHash);
    }

    public function findBrowserJoin(string $id): ?BrowserJoin
    {
        return $this->inner->findBrowserJoin($id);
    }

    public function authorizeBrowserJoin(string $codeHash, string $sessionKey, ?string $accountId, ?string $refreshTokenId, array $scopes, \DateTimeImmutable $at): bool
    {
        return $this->inner->authorizeBrowserJoin($codeHash, $sessionKey, $accountId, $refreshTokenId, $scopes, $at);
    }

    public function submitBrowserJoin(string $codeHash, \DateTimeImmutable $at): bool
    {
        return $this->inner->submitBrowserJoin($codeHash, $at);
    }

    public function extendBrowserJoin(string $id, \DateTimeImmutable $until): void
    {
        $this->inner->extendBrowserJoin($id, $until);
    }

    public function purgeExpired(\DateTimeImmutable $now): void
    {
        $this->inner->purgeExpired($now);
    }
}
