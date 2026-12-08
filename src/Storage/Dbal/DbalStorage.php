<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Storage\Dbal;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Koh\Poppy\Server\Model\AccessToken;
use Koh\Poppy\Server\Model\AuthorizationCode;
use Koh\Poppy\Server\Model\BrowserJoin;
use Koh\Poppy\Server\Model\DeviceAuthorization;
use Koh\Poppy\Server\Model\DeviceStatus;
use Koh\Poppy\Server\Model\RefreshToken;
use Koh\Poppy\Server\Model\Session;
use Koh\Poppy\Server\Model\TokenType;
use Koh\Poppy\Server\Storage\PoppyStorage;

/**
 * PoppyStorage on Doctrine DBAL 3.10 or 4, for every integration.
 *
 * Each operation with a concurrency contract is one statement the database
 * decides: a Session is started by the INSERT that wins its primary key, its
 * account is set by an UPDATE whose WHERE clause carries the "never switches
 * account" rule, a code is taken by the DELETE that removes it, a device
 * authorization and a browser-join code by an UPDATE whose WHERE clause still
 * expects the earlier state. Whichever request's statement affects the row
 * wins; the other sees zero affected rows and gets nothing.
 *
 * "Save" is an upsert done as UPDATE-then-INSERT. That is not atomic, and does
 * not need to be: every record it writes belongs to the one request that
 * saves it.
 */
final readonly class DbalStorage implements PoppyStorage
{
    public function __construct(
        private Connection $connection,
        private string $prefix = 'koh_poppy_',
    ) {}

    public function findSession(string $key): ?Session
    {
        $row = $this->row('session', ['id' => $key]);
        if ($row === null || ($row['sid'] ?? null) === null) {
            // A 0.2 Session has no sid and can never be named by a 1.0 request.
            return null;
        }

        return new Session(
            self::string($row, 'id'),
            self::string($row, 'client_id'),
            self::string($row, 'sid'),
            self::string($row, 'user_id'),
            self::nullableString($row, 'agent_id'),
            self::time($row, 'created_at'),
            self::time($row, 'expires_at'),
            self::nullableString($row, 'account_id'),
            self::nullableTime($row, 'ended_at'),
        );
    }

    public function startSession(Session $session): Session
    {
        try {
            $this->connection->insert($this->prefix . 'session', [
                'id' => $session->key,
                'client_id' => $session->clientId,
                'sid' => $session->sid,
                'user_id' => $session->userId,
                'agent_id' => $session->agentId,
                'account_id' => $session->accountId,
                'scopes' => '',
                'created_at' => $session->createdAt->getTimestamp(),
                'expires_at' => $session->expiresAt->getTimestamp(),
                'ended_at' => $session->endedAt?->getTimestamp(),
            ]);

            return $session;
        } catch (UniqueConstraintViolationException $exception) {
            return $this->findSession($session->key) ?? throw $exception;
        }
    }

    public function bindSessionAccount(string $key, string $accountId): bool
    {
        $table = $this->connection->quoteIdentifier($this->prefix . 'session');
        $updated = $this->connection->executeStatement(
            sprintf('UPDATE %s SET account_id = ? WHERE id = ? AND (account_id IS NULL OR account_id = ?)', $table),
            [$accountId, $key, $accountId],
        );
        if ($updated === 1) {
            return true;
        }

        // MySQL reports zero rows when the row already held exactly this value.
        return $this->findSession($key)?->accountId === $accountId;
    }

    public function endSession(string $key, \DateTimeImmutable $at): void
    {
        $table = $this->connection->quoteIdentifier($this->prefix . 'session');
        $this->connection->executeStatement(
            sprintf('UPDATE %s SET ended_at = ? WHERE id = ? AND ended_at IS NULL', $table),
            [$at->getTimestamp(), $key],
        );
    }

    public function saveRefreshToken(RefreshToken $token): void
    {
        $this->upsert('account_token', ['id' => $token->id], [
            'hash' => $token->hash,
            'client_id' => $token->clientId,
            // The authorization server sees no User IDs in 1.0; the column stays for 0.2 rows.
            'user_id' => '',
            'account_id' => $token->accountId,
            'scopes' => implode(' ', $token->scopes),
            'issued_at' => $token->issuedAt->getTimestamp(),
            'expires_at' => $token->expiresAt?->getTimestamp(),
            'revoked_at' => $token->revokedAt?->getTimestamp(),
            'jkt' => $token->jkt,
        ]);
    }

    public function findRefreshTokenByHash(string $hash): ?RefreshToken
    {
        $row = $this->row('account_token', ['hash' => $hash]);

        return $row === null ? null : self::refreshToken($row);
    }

    public function findRefreshToken(string $id): ?RefreshToken
    {
        $row = $this->row('account_token', ['id' => $id]);

        return $row === null ? null : self::refreshToken($row);
    }

    public function findRefreshTokensForAccount(string $accountId): array
    {
        $rows = $this->connection->createQueryBuilder()
            ->select('*')
            ->from($this->prefix . 'account_token')
            ->where('account_id = :account')
            ->orderBy('issued_at', 'DESC')
            ->setParameter('account', $accountId)
            ->executeQuery()
            ->fetchAllAssociative();

        return array_map(self::refreshToken(...), $rows);
    }

    public function saveAccessToken(AccessToken $token): void
    {
        $this->connection->insert($this->prefix . 'access_token', [
            'hash' => $token->hash,
            'client_id' => $token->clientId,
            'account_id' => $token->accountId,
            'refresh_token_id' => $token->refreshTokenId,
            'type' => $token->type->value,
            'jkt' => $token->jkt,
            'resource' => $token->resource,
            'scopes' => implode(' ', $token->scopes),
            'issued_at' => $token->issuedAt->getTimestamp(),
            'expires_at' => $token->expiresAt->getTimestamp(),
        ]);
    }

    public function findAccessTokenByHash(string $hash): ?AccessToken
    {
        $row = $this->row('access_token', ['hash' => $hash]);

        return $row === null ? null : new AccessToken(
            self::string($row, 'hash'),
            self::string($row, 'client_id'),
            self::string($row, 'account_id'),
            self::string($row, 'refresh_token_id'),
            TokenType::from(self::string($row, 'type')),
            self::nullableString($row, 'jkt'),
            self::nullableString($row, 'resource'),
            self::scopes($row, 'scopes'),
            self::time($row, 'issued_at'),
            self::time($row, 'expires_at'),
        );
    }

    public function saveAuthorizationCode(AuthorizationCode $code): void
    {
        $this->connection->insert($this->prefix . 'authorization_code', [
            'hash' => $code->hash,
            'client_id' => $code->clientId,
            'redirect_uri' => $code->redirectUri,
            'code_challenge' => $code->codeChallenge,
            'account_id' => $code->accountId,
            'scopes' => implode(' ', $code->scopes),
            'expires_at' => $code->expiresAt->getTimestamp(),
        ]);
    }

    public function consumeAuthorizationCode(string $hash): ?AuthorizationCode
    {
        $row = $this->row('authorization_code', ['hash' => $hash]);
        if ($row === null || $this->connection->delete($this->prefix . 'authorization_code', ['hash' => $hash]) !== 1) {
            return null;
        }

        return new AuthorizationCode(
            self::string($row, 'hash'),
            self::string($row, 'client_id'),
            self::string($row, 'redirect_uri'),
            self::string($row, 'code_challenge'),
            self::string($row, 'account_id'),
            self::scopes($row, 'scopes'),
            self::time($row, 'expires_at'),
        );
    }

    public function saveDeviceAuthorization(DeviceAuthorization $authorization): void
    {
        $this->upsert('device_authorization', ['device_code_hash' => $authorization->deviceCodeHash], [
            'user_code' => $authorization->userCode,
            'client_id' => $authorization->clientId,
            'requested_scopes' => implode(' ', $authorization->requestedScopes),
            'granted_scopes' => implode(' ', $authorization->grantedScopes),
            'status' => $authorization->status->value,
            'account_id' => $authorization->accountId,
            'expires_at' => $authorization->expiresAt->getTimestamp(),
            'interval_seconds' => $authorization->interval,
            'last_polled_at' => $authorization->lastPolledAt?->getTimestamp(),
        ]);
    }

    public function findDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization
    {
        $row = $this->row('device_authorization', ['device_code_hash' => $deviceCodeHash]);

        return $row === null ? null : self::deviceAuthorization($row);
    }

    public function findDeviceAuthorizationByUserCode(string $userCode): ?DeviceAuthorization
    {
        $row = $this->connection->createQueryBuilder()
            ->select('*')
            ->from($this->prefix . 'device_authorization')
            ->where('user_code = :code')
            ->orderBy('expires_at', 'DESC')
            ->setMaxResults(1)
            ->setParameter('code', $userCode)
            ->executeQuery()
            ->fetchAssociative();

        return $row === false ? null : self::deviceAuthorization($row);
    }

    public function recordDevicePoll(string $deviceCodeHash, \DateTimeImmutable $at, int $interval): void
    {
        $this->connection->update(
            $this->prefix . 'device_authorization',
            ['interval_seconds' => $interval, 'last_polled_at' => $at->getTimestamp()],
            ['device_code_hash' => $deviceCodeHash, 'status' => DeviceStatus::Pending->value],
        );
    }

    public function approveDeviceAuthorization(string $deviceCodeHash, string $accountId, array $grantedScopes): bool
    {
        return $this->connection->update(
            $this->prefix . 'device_authorization',
            ['status' => DeviceStatus::Approved->value, 'account_id' => $accountId, 'granted_scopes' => implode(' ', $grantedScopes)],
            ['device_code_hash' => $deviceCodeHash, 'status' => DeviceStatus::Pending->value],
        ) === 1;
    }

    public function denyDeviceAuthorization(string $deviceCodeHash): bool
    {
        return $this->connection->update(
            $this->prefix . 'device_authorization',
            ['status' => DeviceStatus::Denied->value],
            ['device_code_hash' => $deviceCodeHash, 'status' => DeviceStatus::Pending->value],
        ) === 1;
    }

    public function consumeApprovedDeviceAuthorization(string $deviceCodeHash): ?DeviceAuthorization
    {
        $authorization = $this->findDeviceAuthorization($deviceCodeHash);
        if ($authorization === null || $authorization->status !== DeviceStatus::Approved) {
            return null;
        }

        $taken = $this->connection->update(
            $this->prefix . 'device_authorization',
            ['status' => DeviceStatus::Consumed->value],
            ['device_code_hash' => $deviceCodeHash, 'status' => DeviceStatus::Approved->value],
        );

        return $taken === 1 ? $authorization : null;
    }

    public function cancelApprovedSignIns(string $accountId, string $clientId): void
    {
        $this->connection->delete($this->prefix . 'authorization_code', ['account_id' => $accountId, 'client_id' => $clientId]);
        $this->connection->update(
            $this->prefix . 'device_authorization',
            ['status' => DeviceStatus::Denied->value],
            ['account_id' => $accountId, 'client_id' => $clientId, 'status' => DeviceStatus::Approved->value],
        );
    }

    public function saveBrowserJoin(BrowserJoin $join): void
    {
        $this->connection->insert($this->prefix . 'browser_join', [
            'id' => $join->id,
            'code_hash' => $join->codeHash,
            'binding_hash' => $join->bindingHash,
            'session_id' => $join->sessionKey,
            'account_id' => $join->accountId,
            'refresh_token_id' => $join->refreshTokenId,
            'scopes' => implode(' ', $join->scopes),
            'created_at' => $join->createdAt->getTimestamp(),
            'code_expires_at' => $join->codeExpiresAt->getTimestamp(),
            'authorized_at' => $join->authorizedAt?->getTimestamp(),
            'submitted_at' => $join->submittedAt?->getTimestamp(),
            'expires_at' => $join->expiresAt->getTimestamp(),
        ]);
    }

    public function findBrowserJoinByCode(string $codeHash): ?BrowserJoin
    {
        $row = $this->row('browser_join', ['code_hash' => $codeHash]);

        return $row === null ? null : self::browserJoin($row);
    }

    public function findBrowserJoin(string $id): ?BrowserJoin
    {
        $row = $this->row('browser_join', ['id' => $id]);

        return $row === null ? null : self::browserJoin($row);
    }

    public function authorizeBrowserJoin(string $codeHash, string $sessionKey, ?string $accountId, ?string $refreshTokenId, array $scopes, \DateTimeImmutable $at): bool
    {
        $table = $this->connection->quoteIdentifier($this->prefix . 'browser_join');

        return $this->connection->executeStatement(
            sprintf('UPDATE %s SET session_id = ?, account_id = ?, refresh_token_id = ?, scopes = ?, authorized_at = ? WHERE code_hash = ? AND authorized_at IS NULL AND submitted_at IS NULL AND code_expires_at > ?', $table),
            [$sessionKey, $accountId, $refreshTokenId, implode(' ', $scopes), $at->getTimestamp(), $codeHash, $at->getTimestamp()],
        ) === 1;
    }

    public function submitBrowserJoin(string $codeHash, \DateTimeImmutable $at): bool
    {
        $table = $this->connection->quoteIdentifier($this->prefix . 'browser_join');

        return $this->connection->executeStatement(
            sprintf('UPDATE %s SET submitted_at = ? WHERE code_hash = ? AND submitted_at IS NULL', $table),
            [$at->getTimestamp(), $codeHash],
        ) === 1;
    }

    public function extendBrowserJoin(string $id, \DateTimeImmutable $until): void
    {
        $this->connection->update($this->prefix . 'browser_join', ['expires_at' => $until->getTimestamp()], ['id' => $id]);
    }

    public function purgeExpired(\DateTimeImmutable $now): void
    {
        $time = $now->getTimestamp();
        foreach (['session', 'session_token', 'access_token', 'authorization_code', 'device_authorization', 'browser_join'] as $table) {
            $this->connection->executeStatement(
                sprintf('DELETE FROM %s WHERE expires_at <= ?', $this->connection->quoteIdentifier($this->prefix . $table)),
                [$time],
            );
        }

        // Revoked refresh tokens are kept until they would have expired, so a
        // revoked token presented again is still recognised and refused as such.
        $this->connection->executeStatement(
            sprintf('DELETE FROM %s WHERE expires_at IS NOT NULL AND expires_at <= ?', $this->connection->quoteIdentifier($this->prefix . 'account_token')),
            [$time],
        );
    }

    /**
     * @param array<string, string>                      $key
     * @param array<string, string|int|null> $values
     */
    private function upsert(string $table, array $key, array $values): void
    {
        $updated = $this->connection->update($this->prefix . $table, $values, $key);
        if ($updated === 0 && $this->row($table, $key) === null) {
            $this->connection->insert($this->prefix . $table, $key + $values);
        }
    }

    /**
     * @param array<string, string> $key
     *
     * @return array<string, mixed>|null
     */
    private function row(string $table, array $key): ?array
    {
        $query = $this->connection->createQueryBuilder()->select('*')->from($this->prefix . $table)->setMaxResults(1);
        foreach ($key as $column => $value) {
            $query->andWhere($column . ' = :' . $column)->setParameter($column, $value);
        }

        $row = $query->executeQuery()->fetchAssociative();

        return $row === false ? null : $row;
    }

    /** @param array<string, mixed> $row */
    private static function refreshToken(array $row): RefreshToken
    {
        return new RefreshToken(
            self::string($row, 'id'),
            self::string($row, 'hash'),
            self::string($row, 'client_id'),
            self::string($row, 'account_id'),
            self::scopes($row, 'scopes'),
            self::time($row, 'issued_at'),
            self::nullableTime($row, 'expires_at'),
            self::nullableTime($row, 'revoked_at'),
            self::nullableString($row, 'jkt'),
        );
    }

    /** @param array<string, mixed> $row */
    private static function browserJoin(array $row): BrowserJoin
    {
        return new BrowserJoin(
            self::string($row, 'id'),
            self::string($row, 'code_hash'),
            self::string($row, 'binding_hash'),
            self::time($row, 'created_at'),
            self::time($row, 'code_expires_at'),
            self::time($row, 'expires_at'),
            self::nullableString($row, 'session_id'),
            self::nullableString($row, 'account_id'),
            self::nullableString($row, 'refresh_token_id'),
            self::scopes($row, 'scopes'),
            self::nullableTime($row, 'authorized_at'),
            self::nullableTime($row, 'submitted_at'),
        );
    }

    /** @param array<string, mixed> $row */
    private static function deviceAuthorization(array $row): DeviceAuthorization
    {
        return new DeviceAuthorization(
            self::string($row, 'device_code_hash'),
            self::string($row, 'user_code'),
            self::string($row, 'client_id'),
            self::scopes($row, 'requested_scopes'),
            self::time($row, 'expires_at'),
            (int) self::scalar($row, 'interval_seconds'),
            DeviceStatus::from(self::string($row, 'status')),
            self::nullableString($row, 'account_id'),
            self::scopes($row, 'granted_scopes'),
            self::nullableTime($row, 'last_polled_at'),
        );
    }

    /** @param array<string, mixed> $row */
    private static function string(array $row, string $column): string
    {
        return (string) self::scalar($row, $column);
    }

    /** @param array<string, mixed> $row */
    private static function nullableString(array $row, string $column): ?string
    {
        return ($row[$column] ?? null) === null ? null : self::string($row, $column);
    }

    /**
     * @param array<string, mixed> $row
     *
     * @return list<string>
     */
    private static function scopes(array $row, string $column): array
    {
        $value = self::string($row, $column);

        return $value === '' ? [] : explode(' ', $value);
    }

    /** @param array<string, mixed> $row */
    private static function time(array $row, string $column): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (int) self::scalar($row, $column));
    }

    /** @param array<string, mixed> $row */
    private static function nullableTime(array $row, string $column): ?\DateTimeImmutable
    {
        return ($row[$column] ?? null) === null ? null : self::time($row, $column);
    }

    /** @param array<string, mixed> $row */
    private static function scalar(array $row, string $column): string|int|float|bool
    {
        $value = $row[$column] ?? null;
        if (!is_scalar($value)) {
            throw new \UnexpectedValueException(sprintf('Column %s is missing or not scalar.', $column));
        }

        return $value;
    }
}
