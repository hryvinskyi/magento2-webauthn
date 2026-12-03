<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterface;

/**
 * A browser's answer to request options, decoded
 */
class AssertionResponse implements AssertionResponseInterface
{
    /**
     * Every parameter stays required: in production mode a generated factory treats a null argument as missing and
     * falls back to a default, so the user handle reaches this class as null only because it has none.
     *
     * @param string $credentialId
     * @param string $clientDataJson
     * @param string $authenticatorData
     * @param string $signature
     * @param string|null $userHandle
     */
    public function __construct(
        private readonly string $credentialId,
        private readonly string $clientDataJson,
        private readonly string $authenticatorData,
        private readonly string $signature,
        private readonly ?string $userHandle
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
    public function getAuthenticatorData(): string
    {
        return $this->authenticatorData;
    }

    /**
     * @inheritDoc
     */
    public function getSignature(): string
    {
        return $this->signature;
    }

    /**
     * @inheritDoc
     */
    public function getUserHandle(): ?string
    {
        return $this->userHandle;
    }
}
