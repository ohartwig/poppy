<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tests\Tasks;

use Koh\Poppy\Tasks\Alternative;
use Koh\Poppy\Tasks\TaskCoverage;
use Koh\Poppy\Tests\Support\TestCompany;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

/** `GET {tasks.endpoint}` (Poppy 1.0, section 9). */
final class TasksEndpointTest extends TestCase
{
    public function testListsExcludedTasksSkillsAndTheFeedbackEndpoint(): void
    {
        $configuration = TestCompany::configuration();
        $coverage = new TaskCoverage(
            [
                'Send a wire transfer' => Alternative::webPage('https://shop.example/transfers', 'Only in the app.'),
                'Close an account' => null,
                'Apply a gift card' => new Alternative('Use the payment API.', [['type' => 'openapi', 'url' => TestCompany::OPENAPI, 'operation_id' => 'applyGiftCard'], ['type' => 'mcp', 'url' => TestCompany::MCP, 'tool' => 'gift_card']]),
            ],
            'https://shop.example/poppy/feedback',
            $configuration->apis,
            ['$schema' => 'https://schemas.agentskills.io/discovery/0.2.0/schema.json', 'skills' => []],
        );
        $response = (new TestCompany())->server->tasksEndpoint($coverage)->handle(new ServerRequest('GET', 'https://shop.example/poppy/tasks'));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('public, max-age=300', $response->getHeaderLine('Cache-Control'), 'the same for every Session, so caches may keep it');
        self::assertSame([
            'excluded_tasks' => [
                ['task' => 'Send a wire transfer', 'alternative' => ['instructions' => 'Only in the app.', 'references' => [['type' => 'web', 'url' => 'https://shop.example/transfers']]]],
                ['task' => 'Close an account'],
                ['task' => 'Apply a gift card', 'alternative' => ['instructions' => 'Use the payment API.', 'references' => [['type' => 'openapi', 'url' => TestCompany::OPENAPI, 'operation_id' => 'applyGiftCard'], ['type' => 'mcp', 'url' => TestCompany::MCP, 'tool' => 'gift_card']]]],
            ],
            'skill_index' => ['$schema' => 'https://schemas.agentskills.io/discovery/0.2.0/schema.json', 'skills' => []],
            'feedback' => ['endpoint' => 'https://shop.example/poppy/feedback'],
        ], TestCompany::json($response));
        self::assertSame('https://shop.example/poppy/feedback', $coverage->feedbackEndpoint());
    }

    public function testAnEmptyResponseIsAnObject(): void
    {
        $tasks = (new TestCompany())->server->tasksEndpoint(new TaskCoverage());

        self::assertSame('{}', (string) $tasks->handle(new ServerRequest('GET', 'https://shop.example/poppy/tasks'))->getBody());
        self::assertSame(405, $tasks->handle(new ServerRequest('POST', 'https://shop.example/poppy/tasks'))->getStatusCode());
        self::assertSame(200, $tasks->handle(new ServerRequest('HEAD', 'https://shop.example/poppy/tasks'))->getStatusCode());
    }

    public function testRefusesWhatAPersonalAgentMustIgnore(): void
    {
        foreach ([
            static fn () => new TaskCoverage(['Pay' => new Alternative(null, [['type' => 'openapi', 'url' => 'https://other.example/openapi.json', 'operation_id' => 'x']])]),
            static fn () => new TaskCoverage(feedbackEndpoint: 'http://shop.example/feedback'),
            static fn () => new TaskCoverage([' ' => null]),
            static fn () => new TaskCoverage([str_repeat('t', 201) => null]),
            static fn () => new Alternative(),
            static fn () => new Alternative(' '),
            static fn () => new Alternative(null, [['type' => 'ftp', 'url' => 'https://shop.example']]),
            static fn () => new Alternative(null, [['type' => 'web', 'url' => 'http://shop.example']]),
            static fn () => new Alternative(null, [['type' => 'openapi', 'url' => 'https://shop.example/openapi.json']]),
            static fn () => new Alternative(null, [['type' => 'mcp', 'url' => 'https://shop.example/mcp', 'tool' => '']]),
        ] as $build) {
            try {
                $build();
                self::fail('expected a refusal');
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
