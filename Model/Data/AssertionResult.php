<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\AssertionResultInterface;

/**
 * A verified use of a passkey
 */
class AssertionResult implements AssertionResultInterface
{
    /**
     * Every parameter stays required: in production mode a generated factory treats a null argument as missing and
     * falls back to a default, so the user handle reaches this class as null only because it has none.
     *
     * @param string $credentialId
     * @param int $signCount
     * @param bool $userVerified
     * @param string|null $userHandle
     */
    public function __construct(
        private readonly string $credentialId,
        private readonly int $signCount,
        private readonly bool $userVerified,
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
    public function getSignCount(): int
    {
        return $this->signCount;
    }

    /**
     * @inheritDoc
     */
    public function isUserVerified(): bool
    {
        return $this->userVerified;
    }

    /**
     * @inheritDoc
     */
    public function getUserHandle(): ?string
    {
        return $this->userHandle;
    }
}
