<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\CeremonyVerifierInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResultInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResultInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\RegisteredCredentialInterface;
use Hryvinskyi\WebAuthn\Api\Data\RegisteredCredentialInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\Data\StoredCredentialInterface;
use Hryvinskyi\WebAuthn\Api\Exception\CeremonyFailedException;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnFactory;

/**
 * Verifies ceremonies with the lbuchs/webauthn library, the only class that names it
 *
 * Before the library runs, the client data must name a ceremony of the expected type and an origin the relying
 * party lists exactly (the library alone would accept any host under the relying party's domain, on any port).
 * The library then checks the challenge, the relying party hash, the signature and the flags, with the person both
 * present and verified. A registration accepts every attestation format without a root-certificate check, since a
 * passkey sends none, and the id the browser announced must be the one the authenticator attested.
 *
 * A signature counter that does not grow refuses an assertion whenever the stored or the new count is not zero:
 * the passkey may have been cloned. A device that counts nothing reports 0 every time and is accepted.
 *
 * Any failure of the library, an exception or an error on malformed input, becomes a CeremonyFailedException with
 * the failure as its cause. A new library object is made for every ceremony: it keeps the challenge and the counter
 * of the last one it processed.
 */
class LbuchsCeremonyVerifier implements CeremonyVerifierInterface
{
    private const TYPE_CREATE = 'webauthn.create';
    private const TYPE_GET = 'webauthn.get';
    private const FLAGS_OFFSET = 32;
    private const FLAG_USER_VERIFIED = 0x04;

    /**
     * @param WebAuthnFactory $webAuthnFactory
     * @param RegisteredCredentialInterfaceFactory $registeredCredentialFactory
     * @param AssertionResultInterfaceFactory $assertionResultFactory
     */
    public function __construct(
        private readonly WebAuthnFactory $webAuthnFactory,
        private readonly RegisteredCredentialInterfaceFactory $registeredCredentialFactory,
        private readonly AssertionResultInterfaceFactory $assertionResultFactory
    ) {
    }

    /**
     * @inheritDoc
     */
    public function verifyRegistration(
        RelyingPartyInterface $rp,
        string $expectedChallenge,
        RegistrationResponseInterface $response
    ): RegisteredCredentialInterface {
        $this->assertClientData($rp, $response->getClientDataJson(), self::TYPE_CREATE);
        $library = $this->library($rp);
        $data = $this->guarded(static fn (): \stdClass => $library->processCreate(
            $response->getClientDataJson(),
            $response->getAttestationObject(),
            $expectedChallenge,
            true,
            true,
            false,
            false
        ));
        $signCount = $library->getSignatureCounter() ?? 0;
        $credentialId = $data->credentialId ?? null;
        $publicKeyPem = $data->credentialPublicKey ?? null;
        $aaguid = $data->AAGUID ?? null;
        if (!is_string($credentialId) || !is_string($publicKeyPem) || !is_string($aaguid)) {
            throw new CeremonyFailedException(
                new \UnexpectedValueException('The attestation carries no credential id, public key or AAGUID.')
            );
        }
        if (!hash_equals($credentialId, $response->getCredentialId())) {
            throw new CeremonyFailedException(new \UnexpectedValueException(
                'The credential id the browser announced is not the one the authenticator attested.'
            ));
        }

        return $this->registeredCredentialFactory->create([
            'credentialId' => $credentialId,
            'publicKeyPem' => $publicKeyPem,
            'signCount' => $signCount,
            'aaguid' => bin2hex($aaguid),
            'transports' => $response->getTransports(),
            'userVerified' => ($data->userVerified ?? false) === true,
        ]);
    }

    /**
     * @inheritDoc
     */
    public function verifyAssertion(
        RelyingPartyInterface $rp,
        string $expectedChallenge,
        AssertionResponseInterface $response,
        StoredCredentialInterface $credential
    ): AssertionResultInterface {
        $this->assertClientData($rp, $response->getClientDataJson(), self::TYPE_GET);
        $library = $this->library($rp);
        $this->guarded(static fn (): bool => $library->processGet(
            $response->getClientDataJson(),
            $response->getAuthenticatorData(),
            $response->getSignature(),
            $credential->getPublicKeyPem(),
            $expectedChallenge,
            null,
            true,
            true
        ));
        $newCount = $library->getSignatureCounter() ?? 0;
        $storedCount = $credential->getSignCount();
        if (($storedCount !== 0 || $newCount !== 0) && $newCount <= $storedCount) {
            throw new CeremonyFailedException(new \UnexpectedValueException(sprintf(
                'The signature counter did not grow (stored %d, reported %d): the passkey may have been cloned.',
                $storedCount,
                $newCount
            )));
        }

        return $this->assertionResultFactory->create([
            'credentialId' => $response->getCredentialId(),
            'signCount' => $newCount,
            'userVerified' => (ord($response->getAuthenticatorData()[self::FLAGS_OFFSET]) & self::FLAG_USER_VERIFIED)
                !== 0,
            'userHandle' => $response->getUserHandle(),
        ]);
    }

    /**
     * Require the client data to name the expected ceremony type and an origin the relying party lists
     *
     * @param RelyingPartyInterface $rp
     * @param string $clientDataJson
     * @param string $type
     * @return void
     * @throws CeremonyFailedException
     */
    private function assertClientData(RelyingPartyInterface $rp, string $clientDataJson, string $type): void
    {
        $clientData = json_decode($clientDataJson, true);
        if (!is_array($clientData) || ($clientData['type'] ?? null) !== $type) {
            throw new CeremonyFailedException(
                new \UnexpectedValueException(sprintf('The client data is not of a %s ceremony.', $type))
            );
        }
        $origin = $clientData['origin'] ?? null;
        if (!is_string($origin) || !in_array($origin, $rp->getOrigins(), true)) {
            throw new CeremonyFailedException(new \UnexpectedValueException(sprintf(
                'The client data names the origin "%s", which the relying party does not list.',
                is_string($origin) ? $origin : ''
            )));
        }
    }

    /**
     * Make a library object for one ceremony of the relying party, binary fields read as base64url
     *
     * @param RelyingPartyInterface $rp
     * @return WebAuthn
     * @throws CeremonyFailedException
     */
    private function library(RelyingPartyInterface $rp): WebAuthn
    {
        return $this->guarded(fn (): WebAuthn => $this->webAuthnFactory->create([
            'rpName' => $rp->getName(),
            'rpId' => $rp->getId(),
            'useBase64UrlEncoding' => true,
        ]));
    }

    /**
     * Run a step of the library, turning any failure of it into a refused ceremony with the failure as its cause
     *
     * @template TResult
     * @param \Closure $step
     * @phpstan-param \Closure(): TResult $step
     * @return TResult
     * @throws CeremonyFailedException
     */
    private function guarded(\Closure $step): mixed
    {
        try {
            return $step();
        } catch (\Exception $failure) {
            throw new CeremonyFailedException($failure);
        } catch (\Error $failure) {
            throw new CeremonyFailedException(new \UnexpectedValueException($failure->getMessage(), 0, $failure));
        }
    }
}
