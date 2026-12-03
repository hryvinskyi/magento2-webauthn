<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\StoredCredentialInterface;

/**
 * Creates the stored form of a passkey from what its consumer kept
 *
 * @api
 */
interface StoredCredentialFactoryInterface
{
    /**
     * Create a stored credential
     *
     * @param string $credentialId raw bytes
     * @param string $publicKeyPem
     * @param int $signCount
     * @return StoredCredentialInterface
     */
    public function create(string $credentialId, string $publicKeyPem, int $signCount): StoredCredentialInterface;
}
