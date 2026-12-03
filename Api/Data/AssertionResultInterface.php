<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * A verified use of a passkey
 *
 * @api
 */
interface AssertionResultInterface
{
    /**
     * The id of the credential that signed, raw bytes
     *
     * @return string
     */
    public function getCredentialId(): string;

    /**
     * The signature counter the authenticator reported now: the value its consumer stores for the next check
     *
     * @return int
     */
    public function getSignCount(): int;

    /**
     * Whether the device verified the person (a PIN, a fingerprint, a face)
     *
     * @return bool
     */
    public function isUserVerified(): bool;

    /**
     * The user handle the browser sent, raw bytes; null when it sent none
     *
     * @return string|null
     */
    public function getUserHandle(): ?string;
}
