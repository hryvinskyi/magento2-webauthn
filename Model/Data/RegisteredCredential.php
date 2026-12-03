<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\RegisteredCredentialInterface;

/**
 * A passkey whose creation was verified
 */
class RegisteredCredential implements RegisteredCredentialInterface
{
    /**
     * @param string $credentialId
     * @param string $publicKeyPem
     * @param int $signCount
     * @param string $aaguid
     * @param list<string> $transports
     * @param bool $userVerified
     */
    public function __construct(
        private readonly string $credentialId,
        private readonly string $publicKeyPem,
        private readonly int $signCount,
        private readonly string $aaguid,
        private readonly array $transports,
        private readonly bool $userVerified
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

    /**
     * @inheritDoc
     */
    public function getAaguid(): string
    {
        return $this->aaguid;
    }

    /**
     * @inheritDoc
     */
    public function getTransports(): array
    {
        return $this->transports;
    }

    /**
     * @inheritDoc
     */
    public function isUserVerified(): bool
    {
        return $this->userVerified;
    }
}
