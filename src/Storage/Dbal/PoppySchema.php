<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Storage\Dbal;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;

/**
 * The tables behind DbalStorage, DbalReplayGuard and DbalFeedbackSink.
 *
 * Times are Unix timestamps in integer columns: the same on every platform,
 * comparable in SQL without a timezone, and free of the datetime-type
 * differences between DBAL 3 and 4. Token columns hold SHA-256 hex digests,
 * never tokens.
 *
 * Integrations put these tables into their own schema management — a
 * Doctrine migration in Sylius, ext_tables.sql in TYPO3 — so the names carry
 * a prefix the integration chooses.
 *
 * Schema changes only ever add. Poppy 1.0 replaced the 0.2 Session Token with
 * an OAuth access token that knows no Session, and Sessions are now named by
 * the Personal Agent's `sid`. The 0.2 columns and the `session_token` table
 * stay, unused, so an upgrade never drops data: `session.account_token_id`,
 * `session.scopes`, `account_token.user_id`, `feedback.kind` and the whole
 * `session_token` table are written with neutral values or not at all.
 * upgradeSql() brings a 0.2 installation's tables to this layout.
 */
final class PoppySchema
{
    /**
     * Columns added after the first release, per table: name, type, options.
     *
     * @var array<string, list<array{string, string, array<string, mixed>}>>
     */
    private const ADDED_COLUMNS = [
        'session' => [
            ['sid', Types::STRING, ['length' => 256, 'notnull' => false]],
            ['agent_id', Types::STRING, ['length' => 255, 'notnull' => false]],
            ['ended_at', Types::INTEGER, ['notnull' => false]],
        ],
        'account_token' => [
            ['jkt', Types::STRING, ['length' => 64, 'notnull' => false]],
        ],
    ];

    public static function addTo(Schema $schema, string $prefix): void
    {
        // A Session's id is the SHA-256 of its client_id, sid and User ID.
        $session = $schema->createTable($prefix . 'session');
        $session->addColumn('id', Types::STRING, ['length' => 64]);
        $session->addColumn('client_id', Types::STRING, ['length' => 512]);
        $session->addColumn('user_id', Types::STRING, ['length' => 255]);
        $session->addColumn('account_id', Types::STRING, ['length' => 191, 'notnull' => false]);
        $session->addColumn('account_token_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $session->addColumn('scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $session->addColumn('created_at', Types::INTEGER);
        $session->addColumn('expires_at', Types::INTEGER);
        $session->setPrimaryKey(['id']);
        $session->addIndex(['account_token_id'], $prefix . 'session_account_token');
        $session->addIndex(['expires_at'], $prefix . 'session_expires');

        // Refresh tokens. The table keeps its 0.2 name, so tokens issued then stay valid.
        $refreshToken = $schema->createTable($prefix . 'account_token');
        $refreshToken->addColumn('id', Types::STRING, ['length' => 64]);
        $refreshToken->addColumn('hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $refreshToken->addColumn('client_id', Types::STRING, ['length' => 512]);
        $refreshToken->addColumn('user_id', Types::STRING, ['length' => 255]);
        $refreshToken->addColumn('account_id', Types::STRING, ['length' => 191]);
        $refreshToken->addColumn('scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $refreshToken->addColumn('issued_at', Types::INTEGER);
        $refreshToken->addColumn('expires_at', Types::INTEGER, ['notnull' => false]);
        $refreshToken->addColumn('revoked_at', Types::INTEGER, ['notnull' => false]);
        $refreshToken->setPrimaryKey(['id']);
        $refreshToken->addUniqueIndex(['hash'], $prefix . 'account_token_hash');
        $refreshToken->addIndex(['account_id'], $prefix . 'account_token_account');

        // Unused since Poppy 1.0; kept so an upgrade drops nothing.
        $sessionToken = $schema->createTable($prefix . 'session_token');
        $sessionToken->addColumn('hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $sessionToken->addColumn('session_id', Types::STRING, ['length' => 64]);
        $sessionToken->addColumn('client_id', Types::STRING, ['length' => 512]);
        $sessionToken->addColumn('user_id', Types::STRING, ['length' => 255]);
        $sessionToken->addColumn('type', Types::STRING, ['length' => 8]);
        $sessionToken->addColumn('jkt', Types::STRING, ['length' => 64, 'notnull' => false]);
        $sessionToken->addColumn('resource', Types::STRING, ['length' => 512, 'notnull' => false]);
        $sessionToken->addColumn('scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $sessionToken->addColumn('account_token_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $sessionToken->addColumn('issued_at', Types::INTEGER);
        $sessionToken->addColumn('expires_at', Types::INTEGER);
        $sessionToken->setPrimaryKey(['hash']);
        $sessionToken->addIndex(['expires_at'], $prefix . 'session_token_expires');

        $accessToken = $schema->createTable($prefix . 'access_token');
        $accessToken->addColumn('hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $accessToken->addColumn('client_id', Types::STRING, ['length' => 512]);
        $accessToken->addColumn('account_id', Types::STRING, ['length' => 191]);
        $accessToken->addColumn('refresh_token_id', Types::STRING, ['length' => 64]);
        $accessToken->addColumn('type', Types::STRING, ['length' => 8]);
        $accessToken->addColumn('jkt', Types::STRING, ['length' => 64, 'notnull' => false]);
        $accessToken->addColumn('resource', Types::STRING, ['length' => 512, 'notnull' => false]);
        $accessToken->addColumn('scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $accessToken->addColumn('issued_at', Types::INTEGER);
        $accessToken->addColumn('expires_at', Types::INTEGER);
        $accessToken->setPrimaryKey(['hash']);
        $accessToken->addIndex(['expires_at'], $prefix . 'access_token_expires');

        $code = $schema->createTable($prefix . 'authorization_code');
        $code->addColumn('hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $code->addColumn('client_id', Types::STRING, ['length' => 512]);
        $code->addColumn('redirect_uri', Types::STRING, ['length' => 2048]);
        $code->addColumn('code_challenge', Types::STRING, ['length' => 64]);
        $code->addColumn('account_id', Types::STRING, ['length' => 191]);
        $code->addColumn('scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $code->addColumn('expires_at', Types::INTEGER);
        $code->setPrimaryKey(['hash']);

        $device = $schema->createTable($prefix . 'device_authorization');
        $device->addColumn('device_code_hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $device->addColumn('user_code', Types::STRING, ['length' => 9]);
        $device->addColumn('client_id', Types::STRING, ['length' => 512]);
        $device->addColumn('requested_scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $device->addColumn('granted_scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $device->addColumn('status', Types::STRING, ['length' => 16]);
        $device->addColumn('account_id', Types::STRING, ['length' => 191, 'notnull' => false]);
        $device->addColumn('expires_at', Types::INTEGER);
        $device->addColumn('interval_seconds', Types::INTEGER);
        $device->addColumn('last_polled_at', Types::INTEGER, ['notnull' => false]);
        $device->setPrimaryKey(['device_code_hash']);
        $device->addIndex(['user_code'], $prefix . 'device_user_code');

        $join = $schema->createTable($prefix . 'browser_join');
        $join->addColumn('id', Types::STRING, ['length' => 64]);
        $join->addColumn('code_hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $join->addColumn('binding_hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $join->addColumn('session_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $join->addColumn('account_id', Types::STRING, ['length' => 191, 'notnull' => false]);
        $join->addColumn('refresh_token_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $join->addColumn('scopes', Types::STRING, ['length' => 1024, 'default' => '']);
        $join->addColumn('created_at', Types::INTEGER);
        $join->addColumn('code_expires_at', Types::INTEGER);
        $join->addColumn('authorized_at', Types::INTEGER, ['notnull' => false]);
        $join->addColumn('submitted_at', Types::INTEGER, ['notnull' => false]);
        $join->addColumn('expires_at', Types::INTEGER);
        $join->setPrimaryKey(['id']);
        $join->addUniqueIndex(['code_hash'], $prefix . 'browser_join_code');
        $join->addIndex(['expires_at'], $prefix . 'browser_join_expires');

        // One row per one-time id. The key is a hash of scope and id, so the
        // primary key stays short enough for every engine's index limit.
        $replay = $schema->createTable($prefix . 'replay');
        $replay->addColumn('id_hash', Types::STRING, ['length' => 64, 'fixed' => true]);
        $replay->addColumn('expires_at', Types::INTEGER);
        $replay->setPrimaryKey(['id_hash']);
        $replay->addIndex(['expires_at'], $prefix . 'replay_expires');

        $feedback = $schema->createTable($prefix . 'feedback');
        $feedback->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $feedback->addColumn('client_id', Types::STRING, ['length' => 512]);
        $feedback->addColumn('user_id', Types::STRING, ['length' => 255]);
        $feedback->addColumn('session_id', Types::STRING, ['length' => 64]);
        $feedback->addColumn('signed_in', Types::BOOLEAN, ['default' => false]);
        $feedback->addColumn('kind', Types::STRING, ['length' => 64]);
        $feedback->addColumn('task', Types::STRING, ['length' => 255]);
        $feedback->addColumn('description', Types::TEXT);
        $feedback->addColumn('received_at', Types::INTEGER);
        $feedback->setPrimaryKey(['id']);
        $feedback->addIndex(['received_at'], $prefix . 'feedback_received');

        foreach (self::ADDED_COLUMNS as $name => $columns) {
            self::addColumns($schema->getTable($prefix . $name), $columns);
        }
    }

    /**
     * The statements that bring an existing installation to this layout:
     * CREATE TABLE for each table that is missing, ALTER TABLE … ADD for each
     * column that is missing. Nothing is changed or dropped, so it is safe to
     * run on a database at any earlier layout, and returns nothing on one that
     * is up to date.
     *
     * @return list<string>
     */
    public static function upgradeSql(Connection $connection, string $prefix): array
    {
        $target = new Schema();
        self::addTo($target, $prefix);

        $manager = $connection->createSchemaManager();
        $platform = $connection->getDatabasePlatform();
        $statements = [];

        foreach (self::tableNames($prefix) as $name) {
            $table = $target->getTable($name);
            if (!$manager->tablesExist([$name])) {
                array_push($statements, ...$platform->getCreateTableSQL($table));
                continue;
            }

            $current = $manager->introspectTable($name);
            $missing = [];
            foreach (self::ADDED_COLUMNS[substr($name, strlen($prefix))] ?? [] as $column) {
                if (!$current->hasColumn($column[0])) {
                    $missing[] = $column;
                }
            }
            if ($missing === []) {
                continue;
            }

            $wanted = clone $current;
            self::addColumns($wanted, $missing);
            $diff = $manager->createComparator()->compareTables($current, $wanted);
            array_push($statements, ...$platform->getAlterTableSQL($diff));
        }

        return $statements;
    }

    /** @return list<string> */
    public static function tableNames(string $prefix): array
    {
        return array_map(
            static fn (string $name): string => $prefix . $name,
            ['session', 'account_token', 'session_token', 'access_token', 'authorization_code', 'device_authorization', 'browser_join', 'replay', 'feedback'],
        );
    }

    /** @param list<array{string, string, array<string, mixed>}> $columns */
    private static function addColumns(Table $table, array $columns): void
    {
        foreach ($columns as [$name, $type, $options]) {
            $table->addColumn($name, $type, $options);
        }
    }
}
