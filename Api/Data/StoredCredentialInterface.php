<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * A passkey as its consumer keeps it: what an assertion is verified against
 *
 * @api
 */
interface StoredCredentialInterface
{
    /**
     * The credential id, raw bytes
     *
     * @return string
     */
    public function getCredentialId(): string;

    /**
     * The credential's public key in PEM
     *
     * @return string
     */
    public function getPublicKeyPem(): string;

    /**
     * The last signature counter the authenticator reported; 0 for one that does not count
     *
     * @return int
     */
    public function getSignCount(): int;
}
