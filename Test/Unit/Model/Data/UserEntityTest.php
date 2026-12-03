<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model\Data;

use Hryvinskyi\WebAuthn\Model\Data\UserEntity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A user handle is 16 to 64 bytes: a browser refuses a longer one, and a shorter one is too easy to guess
 */
class UserEntityTest extends TestCase
{
    /**
     * @return array<string, array{0: int, 1: bool}>
     */
    public static function handleLengths(): array
    {
        return [
            'one byte under the shortest' => [15, false],
            'the shortest' => [16, true],
            'the longest' => [64, true],
            'one byte over the longest' => [65, false],
        ];
    }

    /**
     * @param int $length
     * @param bool $accepted
     * @return void
     */
    #[DataProvider('handleLengths')]
    public function testOnlyAHandleOfSixteenToSixtyFourBytesIsAccepted(int $length, bool $accepted): void
    {
        $handle = str_repeat("\x01", $length);
        if (!$accepted) {
            $this->expectException(\InvalidArgumentException::class);
        }

        $user = new UserEntity($handle, 'ann@example.com', 'Ann Example');

        self::assertSame($handle, $user->getHandle());
    }
}
