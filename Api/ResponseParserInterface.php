<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterface;
use Hryvinskyi\WebAuthn\Api\Exception\CeremonyFailedException;

/**
 * Reads what the browser client sends back, as decoded JSON, into raw bytes
 *
 * A registration is `{id, rawId, type, response: {clientDataJSON, attestationObject, transports}}` and an assertion
 * `{id, rawId, type, response: {clientDataJSON, authenticatorData, signature, userHandle}}`, binary fields in
 * base64url without padding, `userHandle` null when the device sent none.
 *
 * @api
 */
interface ResponseParserInterface
{
    /**
     * Read a registration
     *
     * @param array<mixed> $json
     * @return RegistrationResponseInterface
     * @throws CeremonyFailedException for a value of another shape
     */
    public function registration(array $json): RegistrationResponseInterface;

    /**
     * Read an assertion
     *
     * @param array<mixed> $json
     * @return AssertionResponseInterface
     * @throws CeremonyFailedException for a value of another shape
     */
    public function assertion(array $json): AssertionResponseInterface;
}
