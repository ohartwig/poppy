<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server\Storage;

use Koh\Poppy\Server\Model\AccessToken;
use Koh\Poppy\Server\Model\AuthorizationCode;
use Koh\Poppy\Server\Model\BrowserJoin;
use Koh\Poppy\Server\Model\DeviceAuthorization;
use Koh\Poppy\Server\Model\DeviceStatus;
use Koh\Poppy\Server\Model\RefreshToken;
use Koh\Poppy\Server\Model\Session;

/**
 * Reference implementation in memory: for tests, and as a readable statement
 * of what each storage method has to do. Single process only.
 */
final class InMemoryStorage implements PoppyStorage
{
    /** @var array<string, Session> keyed by key */
    private array $sessions = [];

    /** @var array<string, RefreshToken> keyed by id */
    private array $refreshTokens = [];

    /** @var array<string, AccessToken> keyed by hash */
    private array $accessTokens = [];

    /** @var array<string, AuthorizationCode> keyed by hash */
    private array $codes = [];

    /** @var array<string, DeviceAuthorization> keyed by device code hash */
    private array $devices = [];

    /** @var array<string, BrowserJoin> keyed by id */
    private array $browserJoins = [];

    public function findSession(string $key): ?Session
    {
        return $this->sessions[$key] ?? null;
    }

    public function startSession(Session $session): Session
    {
        return $this->sessions[$session->key] ??= $session;
    }

    public function bindSessionAccount(string $key, string $accountId): bool
    {
        $session = $this->sessions[$key] ?? null;
        if ($session === null || ($session->accountId !== null && $session->accountId !== $accountId)) {
            return false;
        }

        $this->sessions[$key] = new Session($session->key, $session->clientId, $session->sid, $session->userId, $session->agentId, $session->createdAt, $session->expiresAt, $accountId, $session->endedAt);

        return true;
    }

    public function endSession(string $key, \DateTimeImmutable $at): void
    {
        $session = $this->sessions[$key] ?? null;
        if ($session !== null && $session->endedAt === null) {
            $this->sessions[$key] = new Session($session->key, $session->clientId, $session->sid, $session->userId, $session->agentId, $session->createdAt, $session->expiresAt, $session->accountId, $at);
        }
    }

    public function saveRefreshToken(RefreshToken $token): void
    {
        $this->refreshTokens[$token->id] = $token;
    }

    public function findRefreshTokenByHash(string $hash): ?RefreshToken
    {
        foreach ($this->refreshTokens as $token) {
            if (hash_equals($token->hash, $hash)) {
                return $token;
            }
        }

        return null;
    }

    public function findRefreshToken(string $id): ?RefreshToken
    {
        return $this->refreshTokens[$id] ?? null;
    }

    public function findRefreshTokensForAccount(string $accountId): array
    {
        return array_values(array_filter($this->refreshTokens, static fn (RefreshToken $token): bool => $token->accountId === $accountId));
    }

    public function saveAccessToken(AccessToken $token): void
    {
        $this->accessTokens[$token->hash] = $token;
    }

    public function findAccessTokenByHash(string $hash): ?AccessToken
    {
        return $this->accessTokens[$hash] ?? null;
    }

    public function saveAuthorizationCode(AuthorizationCode $code): void
    {
        $this->codes[$code->hash] = $code;
    }

    public function consumeAuthorizationCode(string $hash): ?AuthorizationCode
    {
        $code = $this->codes[$hash] ?? null;
        unset($this->codes[$hash]);

        return $code;
    }

    public function saveDeviceAuthorization(DeviceAuthorization $authorization): void
    {
        $this->devices[$authorization->deviceCodeHash] = $authorization;
    }

    public function findDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization
    {
        return $this->devices[$deviceCodeHash] ?? null;
    }

    public function findDeviceAuthorizationByUserCode(string $userCode): ?DeviceAuthorization
    {
        foreach ($this->devices as $authorization) {
            if ($authorization->userCode === $userCode) {
                return $authorization;
            }
        }

        return null;
    }

    public function recordDevicePoll(string $deviceCodeHash, \DateTimeImmutable $at, int $interval): void
    {
        $authorization = $this->pendingDevice($deviceCodeHash);
        if ($authorization !== null) {
            $this->devices[$deviceCodeHash] = $authorization->polled($at, $interval);
        }
    }

    public function approveDeviceAuthorization(string $deviceCodeHash, string $accountId, array $grantedScopes): bool
    {
        $authorization = $this->pendingDevice($deviceCodeHash);
        if ($authorization === null) {
            return false;
        }

        $this->devices[$deviceCodeHash] = $authorization->approve($accountId, $grantedScopes);

        return true;
    }

    public function denyDeviceAuthorization(string $deviceCodeHash): bool
    {
        $authorization = $this->pendingDevice($deviceCodeHash);
        if ($authorization === null) {
            return false;
        }

        $this->devices[$deviceCodeHash] = $authorization->withStatus(DeviceStatus::Denied);

        return true;
    }

    /** The stored record, read at the moment of the write, and only while it is pending. */
    private function pendingDevice(string $deviceCodeHash): ?DeviceAuthorization
    {
        $authorization = $this->devices[$deviceCodeHash] ?? null;

        return $authorization?->status === DeviceStatus::Pending ? $authorization : null;
    }

    public function consumeApprovedDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization
    {
        $authorization = $this->devices[$deviceCodeHash] ?? null;
        if ($authorization === null || $authorization->status !== DeviceStatus::Approved) {
            return null;
        }

        $this->devices[$deviceCodeHash] = $authorization->withStatus(DeviceStatus::Consumed);

        return $authorization;
    }

    public function cancelApprovedSignIns(string $accountId, string $clientId): void
    {
        $this->codes = array_filter(
            $this->codes,
            static fn (AuthorizationCode $code): bool => $code->accountId !== $accountId || $code->clientId !== $clientId,
        );

        foreach ($this->devices as $hash => $device) {
            if ($device->status === DeviceStatus::Approved && $device->accountId === $accountId && $device->clientId === $clientId) {
                $this->devices[$hash] = $device->withStatus(DeviceStatus::Denied);
            }
        }
    }

    public function saveBrowserJoin(BrowserJoin $join): void
    {
        $this->browserJoins[$join->id] = $join;
    }

    public function findBrowserJoinByCode(string $codeHash): ?BrowserJoin
    {
        foreach ($this->browserJoins as $join) {
            if (hash_equals($join->codeHash, $codeHash)) {
                return $join;
            }
        }

        return null;
    }

    public function findBrowserJoin(string $id): ?BrowserJoin
    {
        return $this->browserJoins[$id] ?? null;
    }

    public function authorizeBrowserJoin(string $codeHash, string $sessionKey, ?string $accountId, ?string $refreshTokenId, array $scopes, \DateTimeImmutable $at): bool
    {
        $join = $this->findBrowserJoinByCode($codeHash);
        if ($join === null || $join->authorizedAt !== null || $join->submittedAt !== null || $at >= $join->codeExpiresAt) {
            return false;
        }

        $this->browserJoins[$join->id] = new BrowserJoin($join->id, $join->codeHash, $join->bindingHash, $join->createdAt, $join->codeExpiresAt, $join->expiresAt, $sessionKey, $accountId, $refreshTokenId, $scopes, $at);

        return true;
    }

    public function submitBrowserJoin(string $codeHash, \DateTimeImmutable $at): bool
    {
        $join = $this->findBrowserJoinByCode($codeHash);
        if ($join === null || $join->submittedAt !== null) {
            return false;
        }

        $this->browserJoins[$join->id] = new BrowserJoin($join->id, $join->codeHash, $join->bindingHash, $join->createdAt, $join->codeExpiresAt, $join->expiresAt, $join->sessionKey, $join->accountId, $join->refreshTokenId, $join->scopes, $join->authorizedAt, $at);

        return true;
    }

    public function extendBrowserJoin(string $id, \DateTimeImmutable $until): void
    {
        $join = $this->browserJoins[$id] ?? null;
        if ($join !== null) {
            $this->browserJoins[$id] = new BrowserJoin($join->id, $join->codeHash, $join->bindingHash, $join->createdAt, $join->codeExpiresAt, $until, $join->sessionKey, $join->accountId, $join->refreshTokenId, $join->scopes, $join->authorizedAt, $join->submittedAt);
        }
    }

    public function purgeExpired(\DateTimeImmutable $now): void
    {
        $this->sessions = array_filter($this->sessions, static fn (Session $session): bool => $now < $session->expiresAt);
        $this->accessTokens = array_filter($this->accessTokens, static fn (AccessToken $token): bool => !$token->isExpired($now));
        $this->codes = array_filter($this->codes, static fn (AuthorizationCode $code): bool => $now < $code->expiresAt);
        $this->devices = array_filter($this->devices, static fn (DeviceAuthorization $device): bool => !$device->isExpired($now));
        $this->browserJoins = array_filter($this->browserJoins, static fn (BrowserJoin $join): bool => $now < $join->expiresAt);
        // Revoked refresh tokens are kept until they would have expired, so a
        // revoked token presented again is still recognised and refused as such.
        $this->refreshTokens = array_filter($this->refreshTokens, static fn (RefreshToken $token): bool => $token->expiresAt === null || $now < $token->expiresAt);
    }
}
