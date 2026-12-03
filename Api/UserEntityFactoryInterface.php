<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\UserEntityInterface;

/**
 * Creates the account a passkey is created for
 *
 * @api
 */
interface UserEntityFactoryInterface
{
    /**
     * Create a user entity
     *
     * @param string $handle 16 to 64 raw bytes
     * @param string $name
     * @param string $displayName
     * @return UserEntityInterface
     * @throws \InvalidArgumentException for a handle of another length
     */
    public function create(string $handle, string $name, string $displayName): UserEntityInterface;
}
