<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * A passkey whose creation was verified: what its consumer stores
 *
 * @api
 */
interface RegisteredCredentialInterface extends StoredCredentialInterface
{
    /**
     * The model of the authenticator, 32 lower-case hex characters; all zeros when the device does not say
     *
     * @return string
     */
    public function getAaguid(): string;

    /**
     * The transports the browser reported for the credential
     *
     * @return list<string>
     */
    public function getTransports(): array;

    /**
     * Whether the device verified the person (a PIN, a fingerprint, a face) when the passkey was created
     *
     * @return bool
     */
    public function isUserVerified(): bool;
}
