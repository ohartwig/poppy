<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\Poppy\Discovery;

use Koh\Poppy\Server\Scopes;

/**
 * One scope the Company offers Personal Agents, as `poppy.json` describes it
 * (Poppy 1.0, 3.1 and 4.7): its description in `auth.scopes`, and, if the
 * Company gives them, its hints in `auth.scope_hints`.
 *
 * Hints come as a pair or not at all: a Company MUST include both fields in
 * each entry. `changes` describes the most consequential action the scope
 * allows — `none`, `reversible` or `irreversible` — and `personalData`
 * whether any of them shows or changes the User's personal data.
 */
final readonly class Scope
{
    public const CHANGES_NONE = 'none';

    public const CHANGES_REVERSIBLE = 'reversible';

    public const CHANGES_IRREVERSIBLE = 'irreversible';

    private const MAX_DESCRIPTION = 500;

    public function __construct(
        public string $name,
        public string $description,
        public ?string $changes = null,
        public ?bool $personalData = null,
    ) {
        if (!Scopes::isValid($name)) {
            throw new \InvalidArgumentException('A scope name must be an OAuth scope token (RFC 6749 §3.3).');
        }
        $length = mb_strlen(trim($description));
        if ($length === 0 || $length > self::MAX_DESCRIPTION) {
            throw new \InvalidArgumentException('Every scope needs a description a User and a model can understand.');
        }
        if (($changes === null) !== ($personalData === null)) {
            throw new \InvalidArgumentException('Scope hints need both changes and personal_data, or neither.');
        }
        if ($changes !== null && !in_array($changes, [self::CHANGES_NONE, self::CHANGES_REVERSIBLE, self::CHANGES_IRREVERSIBLE], true)) {
            throw new \InvalidArgumentException('changes must be none, reversible or irreversible.');
        }
    }

    public function hasHints(): bool
    {
        return $this->changes !== null && $this->personalData !== null;
    }

    /** @return array{changes: string, personal_data: bool}|null */
    public function hints(): ?array
    {
        return $this->changes !== null && $this->personalData !== null
            ? ['changes' => $this->changes, 'personal_data' => $this->personalData]
            : null;
    }
}
