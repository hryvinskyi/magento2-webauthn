<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\Base64UrlInterface;
use Hryvinskyi\WebAuthn\Api\CreationOptionsBuilderInterface;
use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\Data\UserEntityInterface;

/**
 * Creation options for a discoverable passkey that verifies the person
 *
 * No attestation is asked for: a passkey's provider is not checked against a list of trusted devices, and asking
 * would only make some browsers show a privacy prompt. The algorithms are offered in the order of preference:
 * ES256, EdDSA, RS256.
 */
class CreationOptionsBuilder implements CreationOptionsBuilderInterface
{
    private const TIMEOUT_MILLISECONDS = 300000;
    private const ALGORITHMS = [-7, -8, -257];

    /**
     * @param Base64UrlInterface $base64Url
     */
    public function __construct(private readonly Base64UrlInterface $base64Url)
    {
    }

    /**
     * @inheritDoc
     */
    public function build(
        RelyingPartyInterface $rp,
        UserEntityInterface $user,
        string $challenge,
        array $excludeCredentialIds
    ): array {
        return [
            'rp' => ['id' => $rp->getId(), 'name' => $rp->getName()],
            'user' => [
                'id' => $this->base64Url->encode($user->getHandle()),
                'name' => $user->getName(),
                'displayName' => $user->getDisplayName(),
            ],
            'challenge' => $this->base64Url->encode($challenge),
            'pubKeyCredParams' => array_map(
                static fn (int $algorithm): array => ['type' => 'public-key', 'alg' => $algorithm],
                self::ALGORITHMS
            ),
            'timeout' => self::TIMEOUT_MILLISECONDS,
            'attestation' => 'none',
            'authenticatorSelection' => [
                'residentKey' => 'required',
                'requireResidentKey' => true,
                'userVerification' => 'required',
            ],
            'excludeCredentials' => array_map(
                fn (string $id): array => ['type' => 'public-key', 'id' => $this->base64Url->encode($id)],
                $excludeCredentialIds
            ),
        ];
    }
}
