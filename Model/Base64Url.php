<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\Base64UrlInterface;

/**
 * Base64url without padding
 *
 * Decoding is strict: a padding character, a character outside the URL-safe alphabet or a length no encoding
 * produces is refused instead of being skipped.
 */
class Base64Url implements Base64UrlInterface
{
    /**
     * @inheritDoc
     */
    public function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * @inheritDoc
     */
    public function decode(string $text): string
    {
        try {
            return sodium_base642bin($text, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        } catch (\SodiumException $invalid) {
            throw new \InvalidArgumentException('The text is not base64url without padding.', 0, $invalid);
        }
    }
}
