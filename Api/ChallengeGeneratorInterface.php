<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

/**
 * Challenges for ceremonies: the consumer keeps one until the browser answers, and uses it once
 *
 * @api
 */
interface ChallengeGeneratorInterface
{
    /**
     * Draw a new challenge: 32 random bytes from a cryptographically secure source
     *
     * @return string
     */
    public function generate(): string;
}
