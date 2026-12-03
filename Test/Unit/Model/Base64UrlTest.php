<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Model\Base64Url;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Binary fields travel as base64url without padding, and a text of any other shape is refused rather than read
 * leniently
 */
class Base64UrlTest extends TestCase
{
    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function encodings(): array
    {
        return [
            'the padding of a short last group is dropped' => ['hello', 'aGVsbG8'],
            'the URL-safe alphabet stands in for + and /' => ["\xfb\xff\xbf", '-_-_'],
        ];
    }

    /**
     * @param string $bytes
     * @param string $text
     * @return void
     */
    #[DataProvider('encodings')]
    public function testBytesAndTheirTextConvertBothWays(string $bytes, string $text): void
    {
        $base64Url = new Base64Url();

        self::assertSame($text, $base64Url->encode($bytes));
        self::assertSame($bytes, $base64Url->decode($text));
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function malformedTexts(): array
    {
        return [
            'padding' => ['aGVsbG8='],
            'a character of the standard alphabet' => ['+/8'],
            'a length no encoding produces' => ['aGVsb'],
        ];
    }

    /**
     * @param string $text
     * @return void
     */
    #[DataProvider('malformedTexts')]
    public function testATextOfAnotherShapeIsRefused(string $text): void
    {
        $this->expectException(\InvalidArgumentException::class);

        (new Base64Url())->decode($text);
    }
}
