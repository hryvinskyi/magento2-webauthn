<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;

/**
 * The options a browser needs to use a passkey
 *
 * @api
 */
interface RequestOptionsBuilderInterface
{
    /**
     * Build the request options, ready to encode as JSON, binary fields in base64url
     *
     * @param RelyingPartyInterface $rp
     * @param string $challenge raw bytes
     * @param list<string> $allowCredentialIds raw ids; empty lets the device offer any passkey it holds for the
     *     relying party (no account named beforehand)
     * @return array<string, mixed>
     */
    public function build(RelyingPartyInterface $rp, string $challenge, array $allowCredentialIds): array;
}
