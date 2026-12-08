<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Server\Storage;

use Koh\Poppy\Server\Model\AccessToken;
use Koh\Poppy\Server\Model\AuthorizationCode;
use Koh\Poppy\Server\Model\BrowserJoin;
use Koh\Poppy\Server\Model\DeviceAuthorization;
use Koh\Poppy\Server\Model\RefreshToken;
use Koh\Poppy\Server\Model\Session;

/**
 * Persistence for the protocol state, implemented once per framework.
 *
 * Several methods carry a concurrency contract, and the protocol's single-use
 * and "never switches account" guarantees rest on them. Each one is a single
 * conditional statement whose affected-row count decides — never a read
 * followed by a write:
 *
 * - startSession(): two first requests of a Session race; both get the one
 *   record that was stored.
 * - bindSessionAccount(): sets the account only while none or the same one
 *   is set.
 * - consumeAuthorizationCode() and consumeApprovedDeviceAuthorization():
 *   hand a record out at most once.
 * - recordDevicePoll(), approveDeviceAuthorization() and
 *   denyDeviceAuthorization(): write only their own columns, and only while
 *   the authorization is still pending.
 * - authorizeBrowserJoin() and submitBrowserJoin(): each succeeds once per
 *   code.
 *
 * Token values and codes are never passed in: lookups use the SHA-256 hash,
 * so a database dump contains no usable token.
 */
interface PoppyStorage
{
    public function findSession(string $key): ?Session;

    /**
     * Stores a new Session, or returns the one already stored under its key
     * when another request started it first. Never overwrites.
     */
    public function startSession(Session $session): Session;

    /**
     * Records the account a Session uses, atomically: succeeds when the
     * Session has no account yet or already has this one, and changes nothing
     * otherwise.
     */
    public function bindSessionAccount(string $key, string $accountId): bool;

    /** Marks a Session ended. Its record stays until it expires, so a request for it gets `session_ended` (5.5). */
    public function endSession(string $key, \DateTimeImmutable $at): void;

    public function saveRefreshToken(RefreshToken $token): void;

    public function findRefreshTokenByHash(string $hash): ?RefreshToken;

    public function findRefreshToken(string $id): ?RefreshToken;

    /**
     * The refresh tokens one account granted, for the account page where the
     * User disconnects Personal Agents (5.5).
     *
     * @return list<RefreshToken>
     */
    public function findRefreshTokensForAccount(string $accountId): array;

    public function saveAccessToken(AccessToken $token): void;

    public function findAccessTokenByHash(string $hash): ?AccessToken;

    public function saveAuthorizationCode(AuthorizationCode $code): void;

    /** Returns the code and removes it, atomically; null when it does not exist or was already taken. */
    public function consumeAuthorizationCode(string $hash): ?AuthorizationCode;

    /** Stores a new device authorization. Later changes go through the transition methods below. */
    public function saveDeviceAuthorization(DeviceAuthorization $authorization): void;

    public function findDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization;

    public function findDeviceAuthorizationByUserCode(string $userCode): ?DeviceAuthorization;

    /**
     * Records a poll: sets the last poll time and the interval, and nothing
     * else. Does nothing unless the authorization is still pending.
     */
    public function recordDevicePoll(string $deviceCodeHash, \DateTimeImmutable $at, int $interval): void;

    /**
     * Moves a pending authorization to approved, atomically; false unless it was pending.
     *
     * @param list<string> $grantedScopes
     */
    public function approveDeviceAuthorization(string $deviceCodeHash, string $accountId, array $grantedScopes): bool;

    /** Moves a pending authorization to denied, atomically; false unless it was pending. */
    public function denyDeviceAuthorization(string $deviceCodeHash): bool;

    /** Moves an approved authorization to consumed, atomically; null unless it was approved. */
    public function consumeApprovedDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization;

    /**
     * Withdraws what one Personal Agent was approved for on one account but
     * has not exchanged yet: removes its authorization codes and moves its
     * approved device authorizations to denied. Called when the User
     * disconnects the agent, so a sign-in approved a minute earlier cannot be
     * turned into a new refresh token afterwards.
     */
    public function cancelApprovedSignIns(string $accountId, string $clientId): void;

    /** Stores the record of a code handed out in step 1 of a browser join (section 6). */
    public function saveBrowserJoin(BrowserJoin $join): void;

    public function findBrowserJoinByCode(string $codeHash): ?BrowserJoin;

    public function findBrowserJoin(string $id): ?BrowserJoin;

    /**
     * Step 2: records who authorized a code, atomically, and only while it is
     * unauthorized, unsubmitted and unexpired at `$at`. False otherwise.
     *
     * @param list<string> $scopes
     */
    public function authorizeBrowserJoin(string $codeHash, string $sessionKey, ?string $accountId, ?string $refreshTokenId, array $scopes, \DateTimeImmutable $at): bool;

    /**
     * Step 3: marks a code submitted, atomically, and only if it never was.
     * The first submission uses the code up whatever the outcome; on success
     * the caller extends the record with extendBrowserJoin().
     */
    public function submitBrowserJoin(string $codeHash, \DateTimeImmutable $at): bool;

    /** Sets how long a joined browser stays tied to its Session. */
    public function extendBrowserJoin(string $id, \DateTimeImmutable $until): void;

    /** Removes expired records. Called from a scheduled task, never on the request path. */
    public function purgeExpired(\DateTimeImmutable $now): void;
}
