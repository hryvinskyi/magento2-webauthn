<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\StoredCredentialInterface;
use Hryvinskyi\WebAuthn\Api\Data\StoredCredentialInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\StoredCredentialFactoryInterface;

/**
 * The typed stored-credential factory, over the factory the platform generates for the credential's contract
 */
class StoredCredentialFactoryAdapter implements StoredCredentialFactoryInterface
{
    /**
     * @param StoredCredentialInterfaceFactory $generated
     */
    public function __construct(private readonly StoredCredentialInterfaceFactory $generated)
    {
    }

    /**
     * @inheritDoc
     */
    public function create(string $credentialId, string $publicKeyPem, int $signCount): StoredCredentialInterface
    {
        return $this->generated->create([
            'credentialId' => $credentialId,
            'publicKeyPem' => $publicKeyPem,
            'signCount' => $signCount,
        ]);
    }
}
