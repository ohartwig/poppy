<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tasks;

use Koh\Poppy\Discovery\Api;
use Koh\Poppy\Http\Url;

/**
 * What the tasks endpoint tells Personal Agents (Poppy 1.0, section 9): the
 * tasks the Company chose not to offer through the protocol, the skills it
 * publishes, and where to send feedback. It replaced `feedback.endpoint` in
 * `poppy.json` in 0.4.
 */
final readonly class TaskCoverage
{
    /**
     * @param array<string, Alternative|null> $excludedTasks each task phrase, with another way to do it if there is one (9.1)
     * @param list<Api>                       $apis          the APIs `poppy.json` lists, which references must name
     * @param array<string, mixed>|null       $skillIndex    an Agent Skills discovery index, `$schema` 0.2.0 (9.4)
     */
    public function __construct(
        private array $excludedTasks = [],
        private ?string $feedbackEndpoint = null,
        private array $apis = [],
        private ?array $skillIndex = null,
    ) {
        if ($feedbackEndpoint !== null && !Url::isHttps($feedbackEndpoint)) {
            throw new \InvalidArgumentException('feedback.endpoint is an HTTPS URL.');
        }

        $listed = array_map(static fn (Api $api): string => $api->url, $apis);
        foreach ($this->entries() as $entry) {
            foreach ($entry['alternative']?->apiUrls() ?? [] as $url) {
                if (!in_array($url, $listed, true)) {
                    throw new \InvalidArgumentException('An openapi or mcp reference must name an API listed in poppy.json.');
                }
            }
        }
    }

    public function feedbackEndpoint(): ?string
    {
        return $this->feedbackEndpoint;
    }

    /** @return array<string, mixed> the tasks response body */
    public function toArray(): array
    {
        $response = [];

        $excluded = [];
        foreach ($this->entries() as $entry) {
            $item = ['task' => $entry['task']];
            if ($entry['alternative'] !== null) {
                $item['alternative'] = $entry['alternative']->toArray();
            }
            $excluded[] = $item;
        }
        if ($excluded !== []) {
            $response['excluded_tasks'] = $excluded;
        }
        if ($this->skillIndex !== null) {
            $response['skill_index'] = $this->skillIndex;
        }
        if ($this->feedbackEndpoint !== null) {
            $response['feedback'] = ['endpoint' => $this->feedbackEndpoint];
        }

        return $response;
    }

    /** @return list<array{task: string, alternative: ?Alternative}> */
    private function entries(): array
    {
        $entries = [];
        foreach ($this->excludedTasks as $task => $alternative) {
            $task = trim((string) $task);
            if ($task === '' || mb_strlen($task) > 200) {
                throw new \InvalidArgumentException('An excluded task is a short phrase.');
            }
            $entries[] = ['task' => $task, 'alternative' => $alternative];
        }

        return $entries;
    }
}
