<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResultInterface;
use Hryvinskyi\WebAuthn\Api\Data\RegisteredCredentialInterface;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\Data\StoredCredentialInterface;
use Hryvinskyi\WebAuthn\Api\Exception\CeremonyFailedException;

/**
 * Verifies what a browser returned from a ceremony
 *
 * Both ceremonies require the device to have seen and verified the person. The consumer hands in the challenge it
 * kept, and must not accept it a second time whatever the outcome.
 *
 * @api
 */
interface CeremonyVerifierInterface
{
    /**
     * Verify the creation of a passkey
     *
     * @param RelyingPartyInterface $rp
     * @param string $expectedChallenge raw bytes
     * @param RegistrationResponseInterface $response
     * @return RegisteredCredentialInterface
     * @throws CeremonyFailedException
     */
    public function verifyRegistration(
        RelyingPartyInterface $rp,
        string $expectedChallenge,
        RegistrationResponseInterface $response
    ): RegisteredCredentialInterface;

    /**
     * Verify a use of a passkey against the credential its consumer stored
     *
     * A signature counter that does not grow, while the stored or the new one is not zero, is refused: the
     * passkey may have been cloned.
     *
     * @param RelyingPartyInterface $rp
     * @param string $expectedChallenge raw bytes
     * @param AssertionResponseInterface $response
     * @param StoredCredentialInterface $credential
     * @return AssertionResultInterface
     * @throws CeremonyFailedException
     */
    public function verifyAssertion(
        RelyingPartyInterface $rp,
        string $expectedChallenge,
        AssertionResponseInterface $response,
        StoredCredentialInterface $credential
    ): AssertionResultInterface;
}
