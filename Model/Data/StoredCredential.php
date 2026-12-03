<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\StoredCredentialInterface;

/**
 * A passkey as its consumer stored it
 */
class StoredCredential implements StoredCredentialInterface
{
    /**
     * @param string $credentialId
     * @param string $publicKeyPem
     * @param int $signCount
     */
    public function __construct(
        private readonly string $credentialId,
        private readonly string $publicKeyPem,
        private readonly int $signCount
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCredentialId(): string
    {
        return $this->credentialId;
    }

    /**
     * @inheritDoc
     */
    public function getPublicKeyPem(): string
    {
        return $this->publicKeyPem;
    }

    /**
     * @inheritDoc
     */
    public function getSignCount(): int
    {
        return $this->signCount;
    }
}
