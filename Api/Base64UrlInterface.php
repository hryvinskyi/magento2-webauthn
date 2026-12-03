<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

/**
 * Base64url without padding, the encoding of every binary field a ceremony exchanges with the browser
 *
 * @api
 */
interface Base64UrlInterface
{
    /**
     * Encode raw bytes
     *
     * @param string $bytes
     * @return string
     */
    public function encode(string $bytes): string;

    /**
     * Decode a base64url text without padding
     *
     * @param string $text
     * @return string raw bytes
     * @throws \InvalidArgumentException for a text that is not base64url without padding
     */
    public function decode(string $text): string;
}
