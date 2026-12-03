<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\Base64UrlInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterface;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Exception\CeremonyFailedException;
use Hryvinskyi\WebAuthn\Api\ResponseParserInterface;

/**
 * Reads the browser client's JSON into raw bytes
 *
 * Every credential is of type public-key, and its id and raw id carry the same bytes. Every binary field is
 * required and must be base64url without padding, except the user handle of an assertion, which may be null or
 * absent. The transports of a registration are hints: absent, they read as none; present, they must be texts.
 */
class ResponseParser implements ResponseParserInterface
{
    /**
     * @param Base64UrlInterface $base64Url
     * @param RegistrationResponseInterfaceFactory $registrationResponseFactory
     * @param AssertionResponseInterfaceFactory $assertionResponseFactory
     */
    public function __construct(
        private readonly Base64UrlInterface $base64Url,
        private readonly RegistrationResponseInterfaceFactory $registrationResponseFactory,
        private readonly AssertionResponseInterfaceFactory $assertionResponseFactory
    ) {
    }

    /**
     * @inheritDoc
     */
    public function registration(array $json): RegistrationResponseInterface
    {
        $credentialId = $this->credentialId($json);
        $response = $this->response($json);

        return $this->registrationResponseFactory->create([
            'credentialId' => $credentialId,
            'clientDataJson' => $this->binary($response, 'clientDataJSON'),
            'attestationObject' => $this->binary($response, 'attestationObject'),
            'transports' => $this->transports($response),
        ]);
    }

    /**
     * @inheritDoc
     */
    public function assertion(array $json): AssertionResponseInterface
    {
        $credentialId = $this->credentialId($json);
        $response = $this->response($json);
        $userHandle = $response['userHandle'] ?? null;

        return $this->assertionResponseFactory->create([
            'credentialId' => $credentialId,
            'clientDataJson' => $this->binary($response, 'clientDataJSON'),
            'authenticatorData' => $this->binary($response, 'authenticatorData'),
            'signature' => $this->binary($response, 'signature'),
            'userHandle' => $userHandle === null ? null : $this->binary($response, 'userHandle'),
        ]);
    }

    /**
     * Read the credential id, checking the type and that the id and the raw id carry the same bytes
     *
     * @param array<mixed> $json
     * @return string
     * @throws CeremonyFailedException
     */
    private function credentialId(array $json): string
    {
        if (($json['type'] ?? null) !== 'public-key') {
            throw new CeremonyFailedException(
                new \UnexpectedValueException('The credential is not of type public-key.')
            );
        }
        $id = $this->binary($json, 'id');
        if ($id !== $this->binary($json, 'rawId')) {
            throw new CeremonyFailedException(
                new \UnexpectedValueException('The credential id and raw id carry different bytes.')
            );
        }

        return $id;
    }

    /**
     * Read the authenticator response object
     *
     * @param array<mixed> $json
     * @return array<mixed>
     * @throws CeremonyFailedException
     */
    private function response(array $json): array
    {
        $response = $json['response'] ?? null;
        if (!is_array($response)) {
            throw new CeremonyFailedException(new \UnexpectedValueException('The credential carries no response.'));
        }

        return $response;
    }

    /**
     * Decode a required base64url field
     *
     * @param array<mixed> $values
     * @param string $field
     * @return string
     * @throws CeremonyFailedException
     */
    private function binary(array $values, string $field): string
    {
        $text = $values[$field] ?? null;
        if (!is_string($text)) {
            throw new CeremonyFailedException(
                new \UnexpectedValueException(sprintf('The field "%s" is missing or not a text.', $field))
            );
        }
        try {
            return $this->base64Url->decode($text);
        } catch (\InvalidArgumentException $invalid) {
            throw new CeremonyFailedException(new \UnexpectedValueException(
                sprintf('The field "%s" is not base64url without padding.', $field),
                0,
                $invalid
            ));
        }
    }

    /**
     * Read the transports of a registration
     *
     * @param array<mixed> $response
     * @return list<string>
     * @throws CeremonyFailedException
     */
    private function transports(array $response): array
    {
        $transports = $response['transports'] ?? [];
        if (!is_array($transports) || !array_is_list($transports)) {
            throw new CeremonyFailedException(new \UnexpectedValueException('The transports are not a list.'));
        }
        $texts = array_values(array_filter($transports, 'is_string'));
        if (count($texts) !== count($transports)) {
            throw new CeremonyFailedException(new \UnexpectedValueException('A transport is not a text.'));
        }

        return $texts;
    }
}
