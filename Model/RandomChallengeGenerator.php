<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\ChallengeGeneratorInterface;

/**
 * Challenges from the operating system's cryptographically secure source
 */
class RandomChallengeGenerator implements ChallengeGeneratorInterface
{
    private const LENGTH = 32;

    /**
     * @inheritDoc
     */
    public function generate(): string
    {
        return random_bytes(self::LENGTH);
    }
}
