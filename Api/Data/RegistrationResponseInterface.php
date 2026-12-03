<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Data;

/**
 * What a browser returned from creating a passkey, decoded to raw bytes
 *
 * @api
 */
interface RegistrationResponseInterface
{
    /**
     * The credential id the browser announced, raw bytes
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
     * The CBOR attestation object, raw bytes
     *
     * @return string
     */
    public function getAttestationObject(): string;

    /**
     * The transports the browser reported for the new credential (hints such as "internal" or "usb")
     *
     * @return list<string>
     */
    public function getTransports(): array;
}
