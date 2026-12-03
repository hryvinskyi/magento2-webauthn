<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * The account a passkey is created for
 *
 * @api
 */
interface UserEntityInterface
{
    /**
     * The user handle: 16 to 64 raw bytes that identify the account and carry no personal data
     *
     * @return string
     */
    public function getHandle(): string;

    /**
     * The account name a device lists the passkey under, such as an email address
     *
     * @return string
     */
    public function getName(): string;

    /**
     * The person's name a device shows beside the account name
     *
     * @return string
     */
    public function getDisplayName(): string;
}
