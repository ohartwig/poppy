<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Tasks;

use Koh\Poppy\Http\Url;

/**
 * Another way to do a task (Poppy 1.0, 9.2): natural-language `instructions`,
 * `references` to interfaces or web pages, or both.
 *
 * A reference is `web` (`url`), `openapi` (`url`, `operation_id`) or `mcp`
 * (`url`, `tool`); an `openapi` or `mcp` reference must name an API listed in
 * `poppy.json`, which TaskCoverage checks.
 */
final readonly class Alternative
{
    private const FIELDS = ['web' => [], 'openapi' => ['operation_id'], 'mcp' => ['tool']];

    /** @param list<array<string, string>> $references */
    public function __construct(
        public ?string $instructions = null,
        public array $references = [],
    ) {
        if (($instructions === null || trim($instructions) === '') && $references === []) {
            throw new \InvalidArgumentException('An alternative needs instructions, references, or both.');
        }
        foreach ($references as $reference) {
            $type = $reference['type'] ?? '';
            $url = $reference['url'] ?? '';
            if (!array_key_exists($type, self::FIELDS) || !Url::isHttps($url)) {
                throw new \InvalidArgumentException('A reference is web, openapi or mcp, with an HTTPS url.');
            }
            foreach (self::FIELDS[$type] as $field) {
                if (($reference[$field] ?? '') === '') {
                    throw new \InvalidArgumentException(sprintf('An %s reference needs %s.', $type, $field));
                }
            }
        }
    }

    public static function webPage(string $url, ?string $instructions = null): self
    {
        return new self($instructions, [['type' => 'web', 'url' => $url]]);
    }

    /** @return list<string> the API URLs the `openapi` and `mcp` references name */
    public function apiUrls(): array
    {
        $urls = [];
        foreach ($this->references as $reference) {
            if (($reference['type'] ?? '') !== 'web') {
                $urls[] = $reference['url'] ?? '';
            }
        }

        return $urls;
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $alternative = [];
        if ($this->instructions !== null && trim($this->instructions) !== '') {
            $alternative['instructions'] = trim($this->instructions);
        }
        if ($this->references !== []) {
            $alternative['references'] = $this->references;
        }

        return $alternative;
    }
}
