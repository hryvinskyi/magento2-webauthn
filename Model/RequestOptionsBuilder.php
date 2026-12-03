<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\Base64UrlInterface;
use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\RequestOptionsBuilderInterface;

/**
 * Request options that require the person to be verified
 *
 * With no passkey named, the allow list is left out rather than sent empty, which lets the device offer every
 * passkey it holds for the relying party.
 */
class RequestOptionsBuilder implements RequestOptionsBuilderInterface
{
    private const TIMEOUT_MILLISECONDS = 300000;

    /**
     * @param Base64UrlInterface $base64Url
     */
    public function __construct(private readonly Base64UrlInterface $base64Url)
    {
    }

    /**
     * @inheritDoc
     */
    public function build(RelyingPartyInterface $rp, string $challenge, array $allowCredentialIds): array
    {
        $options = [
            'challenge' => $this->base64Url->encode($challenge),
            'rpId' => $rp->getId(),
            'timeout' => self::TIMEOUT_MILLISECONDS,
            'userVerification' => 'required',
        ];
        if ($allowCredentialIds !== []) {
            $options['allowCredentials'] = array_map(
                fn (string $id): array => ['type' => 'public-key', 'id' => $this->base64Url->encode($id)],
                $allowCredentialIds
            );
        }

        return $options;
    }
}
