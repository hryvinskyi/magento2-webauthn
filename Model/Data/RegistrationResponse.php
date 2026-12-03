<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterface;

/**
 * A browser's answer to creation options, decoded
 */
class RegistrationResponse implements RegistrationResponseInterface
{
    /**
     * @param string $credentialId
     * @param string $clientDataJson
     * @param string $attestationObject
     * @param list<string> $transports
     */
    public function __construct(
        private readonly string $credentialId,
        private readonly string $clientDataJson,
        private readonly string $attestationObject,
        private readonly array $transports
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
    public function getClientDataJson(): string
    {
        return $this->clientDataJson;
    }

    /**
     * @inheritDoc
     */
    public function getAttestationObject(): string
    {
        return $this->attestationObject;
    }

    /**
     * @inheritDoc
     */
    public function getTransports(): array
    {
        return $this->transports;
    }
}
