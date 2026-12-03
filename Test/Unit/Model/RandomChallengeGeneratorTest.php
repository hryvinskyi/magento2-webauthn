<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Model\RandomChallengeGenerator;
use PHPUnit\Framework\TestCase;

/**
 * A challenge is 32 bytes and a new one every time, so an answer to an old ceremony never fits a new one
 */
class RandomChallengeGeneratorTest extends TestCase
{
    /**
     * @return void
     */
    public function testEachChallengeIsThirtyTwoFreshBytes(): void
    {
        $generator = new RandomChallengeGenerator();

        $first = $generator->generate();
        $second = $generator->generate();

        self::assertSame(32, strlen($first));
        self::assertSame(32, strlen($second));
        self::assertNotSame($first, $second);
    }
}
