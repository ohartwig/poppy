<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Session;

use Koh\Poppy\Exception\PoppyError;
use Koh\Poppy\Session\ProtocolVersion;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** `Poppy-Version` (Poppy 1.0, 3.4). */
final class ProtocolVersionTest extends TestCase
{
    public function testThisIsVersionOneZero(): void
    {
        self::assertSame('1.0', ProtocolVersion::CURRENT);
    }

    public function testCompatibleVersionsAreAccepted(): void
    {
        self::assertSame('1.0', ProtocolVersion::check(self::request('1.0')));
        self::assertSame('1.3', ProtocolVersion::check(self::request('1.3')), 'a later minor version is compatible and handled as 1.0');
        self::assertSame('1.0', ProtocolVersion::check(self::request(' 1.0 ')));
    }

    /** @return iterable<string, array{list<string>}> */
    public static function unsupported(): iterable
    {
        yield 'missing' => [[]];
        yield 'draft 0.2' => [['0.2']];
        yield 'draft 0.4' => [['0.4']];
        yield 'a later major version' => [['2.0']];
        yield 'no minor version' => [['1']];
        yield 'a leading zero' => [['01.0']];
        yield 'three parts' => [['1.0.1']];
        yield 'not a version' => [['latest']];
        yield 'empty' => [['']];
        yield 'twice' => [['1.0', '1.0']];
    }

    /** @param list<string> $values */
    #[DataProvider('unsupported')]
    public function testAnythingElseIsVersionUnsupported(array $values): void
    {
        $request = new ServerRequest('GET', 'https://shop.example/api');
        foreach ($values as $value) {
            $request = $request->withAddedHeader(ProtocolVersion::HEADER, $value);
        }

        try {
            ProtocolVersion::check($request);
            self::fail('expected version_unsupported');
        } catch (PoppyError $error) {
            self::assertSame('version_unsupported', $error->error);
            self::assertSame(400, $error->status);
        }
    }

    private static function request(string $version): ServerRequest
    {
        return (new ServerRequest('GET', 'https://shop.example/api'))->withHeader(ProtocolVersion::HEADER, $version);
    }
}
