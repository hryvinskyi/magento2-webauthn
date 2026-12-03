<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\UserEntityInterface;

/**
 * The account a passkey is created for, with a handle of 16 to 64 bytes
 *
 * A browser refuses a handle longer than 64 bytes; one shorter than 16 is too easy to guess.
 */
class UserEntity implements UserEntityInterface
{
    private const MIN_HANDLE_BYTES = 16;
    private const MAX_HANDLE_BYTES = 64;

    /**
     * @param string $handle
     * @param string $name
     * @param string $displayName
     * @throws \InvalidArgumentException for a handle of another length
     */
    public function __construct(
        private readonly string $handle,
        private readonly string $name,
        private readonly string $displayName
    ) {
        $length = strlen($handle);
        if ($length < self::MIN_HANDLE_BYTES || $length > self::MAX_HANDLE_BYTES) {
            throw new \InvalidArgumentException('A user handle is 16 to 64 bytes.');
        }
    }

    /**
     * @inheritDoc
     */
    public function getHandle(): string
    {
        return $this->handle;
    }

    /**
     * @inheritDoc
     */
    public function getName(): string
    {
        return $this->name;
    }

    /**
     * @inheritDoc
     */
    public function getDisplayName(): string
    {
        return $this->displayName;
    }
}
