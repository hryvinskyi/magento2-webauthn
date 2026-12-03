<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * The relying party a ceremony runs for: the host passkeys are bound to, its name shown by the device, and every
 * origin a browser may report for it
 *
 * @api
 */
interface RelyingPartyInterface
{
    /**
     * The relying party id: a host name, never with a scheme or a port
     *
     * @return string
     */
    public function getId(): string;

    /**
     * The name a device shows when it asks the person to confirm
     *
     * @return string
     */
    public function getName(): string;

    /**
     * Every origin (scheme://host[:port]) a ceremony for this relying party may come from
     *
     * @return list<string>
     */
    public function getOrigins(): array;
}
