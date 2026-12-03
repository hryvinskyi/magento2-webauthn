<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Model\Base64Url;
use Hryvinskyi\WebAuthn\Model\CreationOptionsBuilder;
use Hryvinskyi\WebAuthn\Model\Data\RelyingParty;
use Hryvinskyi\WebAuthn\Model\Data\UserEntity;
use PHPUnit\Framework\TestCase;

/**
 * The creation options ask for a discoverable passkey that verifies the person, with no attestation, signed with
 * ES256, EdDSA or RS256 in that order, and keep the account's existing passkeys from being registered twice
 */
class CreationOptionsBuilderTest extends TestCase
{
    /**
     * @return void
     */
    public function testTheOptionsAreTheJsonTheBrowserClientReads(): void
    {
        $rp = new RelyingParty('shop.example.com', 'Example Shop', ['https://shop.example.com']);
        $user = new UserEntity(str_repeat("\xff", 16), 'ann@example.com', 'Ann Example');

        $options = (new CreationOptionsBuilder(new Base64Url()))->build($rp, $user, 'hello', ["\xfb\xff\xbf"]);

        self::assertSame(
            [
                'rp' => ['id' => 'shop.example.com', 'name' => 'Example Shop'],
                'user' => [
                    'id' => '_____________________w',
                    'name' => 'ann@example.com',
                    'displayName' => 'Ann Example',
                ],
                'challenge' => 'aGVsbG8',
                'pubKeyCredParams' => [
                    ['type' => 'public-key', 'alg' => -7],
                    ['type' => 'public-key', 'alg' => -8],
                    ['type' => 'public-key', 'alg' => -257],
                ],
                'timeout' => 300000,
                'attestation' => 'none',
                'authenticatorSelection' => [
                    'residentKey' => 'required',
                    'requireResidentKey' => true,
                    'userVerification' => 'required',
                ],
                'excludeCredentials' => [['type' => 'public-key', 'id' => '-_-_']],
            ],
            $options
        );
    }
}
