<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\UserEntityInterface;
use Hryvinskyi\WebAuthn\Api\Data\UserEntityInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\UserEntityFactoryInterface;

/**
 * The typed user entity factory, over the factory the platform generates for the entity's contract
 */
class UserEntityFactoryAdapter implements UserEntityFactoryInterface
{
    /**
     * @param UserEntityInterfaceFactory $generated
     */
    public function __construct(private readonly UserEntityInterfaceFactory $generated)
    {
    }

    /**
     * @inheritDoc
     */
    public function create(string $handle, string $name, string $displayName): UserEntityInterface
    {
        return $this->generated->create(['handle' => $handle, 'name' => $name, 'displayName' => $displayName]);
    }
}
