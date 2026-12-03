<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\Data\UserEntityInterface;

/**
 * The options a browser needs to create a passkey
 *
 * @api
 */
interface CreationOptionsBuilderInterface
{
    /**
     * Build the creation options, ready to encode as JSON, binary fields in base64url
     *
     * The passkey asked for is discoverable and verifies the person; no attestation is asked for.
     *
     * @param RelyingPartyInterface $rp
     * @param UserEntityInterface $user
     * @param string $challenge raw bytes
     * @param list<string> $excludeCredentialIds raw ids of the passkeys the account already has
     * @return array<string, mixed>
     */
    public function build(
        RelyingPartyInterface $rp,
        UserEntityInterface $user,
        string $challenge,
        array $excludeCredentialIds
    ): array;
}
