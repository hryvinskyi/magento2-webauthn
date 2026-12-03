<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Model\Base64Url;
use Hryvinskyi\WebAuthn\Model\Data\RelyingParty;
use Hryvinskyi\WebAuthn\Model\RequestOptionsBuilder;
use PHPUnit\Framework\TestCase;

/**
 * The request options require the person to be verified and name the passkeys allowed; with none named, the list is
 * left out, so the device offers every passkey it holds for the relying party
 */
class RequestOptionsBuilderTest extends TestCase
{
    /**
     * @return void
     */
    public function testTheOptionsNameTheAllowedPasskeys(): void
    {
        $builder = new RequestOptionsBuilder(new Base64Url());

        $options = $builder->build($this->relyingParty(), 'hello', ["\xfb\xff\xbf"]);

        self::assertSame(
            [
                'challenge' => 'aGVsbG8',
                'rpId' => 'shop.example.com',
                'timeout' => 300000,
                'userVerification' => 'required',
                'allowCredentials' => [['type' => 'public-key', 'id' => '-_-_']],
            ],
            $options
        );
    }

    /**
     * @return void
     */
    public function testWithNoPasskeyNamedTheAllowListIsLeftOut(): void
    {
        $options = (new RequestOptionsBuilder(new Base64Url()))->build($this->relyingParty(), 'hello', []);

        self::assertSame(
            [
                'challenge' => 'aGVsbG8',
                'rpId' => 'shop.example.com',
                'timeout' => 300000,
                'userVerification' => 'required',
            ],
            $options
        );
    }

    /**
     * @return RelyingParty
     */
    private function relyingParty(): RelyingParty
    {
        return new RelyingParty('shop.example.com', 'Example Shop', ['https://shop.example.com']);
    }
}
