<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * What a browser returned from using a passkey, decoded to raw bytes
 *
 * @api
 */
interface AssertionResponseInterface
{
    /**
     * The id of the credential that signed, raw bytes
     *
     * @return string
     */
    public function getCredentialId(): string;

    /**
     * The client data JSON, as the browser signed it
     *
     * @return string
     */
    public function getClientDataJson(): string;

    /**
     * The authenticator data, raw bytes
     *
     * @return string
     */
    public function getAuthenticatorData(): string;

    /**
     * The signature over the authenticator data and the hash of the client data, raw bytes
     *
     * @return string
     */
    public function getSignature(): string;

    /**
     * The user handle the passkey was created with, raw bytes; null when the browser sent none
     *
     * @return string|null
     */
    public function getUserHandle(): ?string;
}
