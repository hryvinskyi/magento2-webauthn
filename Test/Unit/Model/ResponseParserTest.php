<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Exception\CeremonyFailedException;
use Hryvinskyi\WebAuthn\Model\Base64Url;
use Hryvinskyi\WebAuthn\Model\Data\AssertionResponse;
use Hryvinskyi\WebAuthn\Model\Data\RegistrationResponse;
use Hryvinskyi\WebAuthn\Model\ResponseParser;
use Hryvinskyi\WebAuthn\Test\Unit\GeneratedFactories;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The parser reads the browser client's JSON into raw bytes and refuses anything of another shape: a credential
 * type other than public-key, an id and a raw id of different bytes, a binary field that is not base64url, a missing
 * field
 */
class ResponseParserTest extends TestCase
{
    use GeneratedFactories;

    /**
     * @return void
     */
    public function testARegistrationIsReadIntoRawBytes(): void
    {
        $response = $this->parser()->registration($this->registration());

        self::assertSame("\xfb\xff\xbf", $response->getCredentialId());
        self::assertSame('hello', $response->getClientDataJson());
        self::assertSame("\x00\x01\x02", $response->getAttestationObject());
        self::assertSame(['internal', 'hybrid'], $response->getTransports());
    }

    /**
     * @return void
     */
    public function testARegistrationWithoutTransportsReadsAsNone(): void
    {
        $json = $this->registration();
        unset($json['response']['transports']);

        self::assertSame([], $this->parser()->registration($json)->getTransports());
    }

    /**
     * @return array<string, array{0: \Closure(array<mixed>): array<mixed>}>
     */
    public static function malformedRegistrations(): array
    {
        return [
            'a credential type other than public-key' => [
                static fn (array $json): array => ['type' => 'password'] + $json,
            ],
            'an id and a raw id of different bytes' => [
                static fn (array $json): array => ['rawId' => 'AAEC'] + $json,
            ],
            'a binary field that is not base64url' => [
                static function (array $json): array {
                    $response = is_array($json['response']) ? $json['response'] : [];
                    $json['response'] = ['attestationObject' => 'AA+C'] + $response;

                    return $json;
                },
            ],
            'a missing field' => [
                static function (array $json): array {
                    $response = is_array($json['response']) ? $json['response'] : [];
                    unset($response['clientDataJSON']);
                    $json['response'] = $response;

                    return $json;
                },
            ],
            'transports that are not texts' => [
                static function (array $json): array {
                    $response = is_array($json['response']) ? $json['response'] : [];
                    $json['response'] = ['transports' => ['internal', 7]] + $response;

                    return $json;
                },
            ],
        ];
    }

    /**
     * @param \Closure(array<mixed>): array<mixed> $malform
     * @return void
     */
    #[DataProvider('malformedRegistrations')]
    public function testARegistrationOfAnotherShapeIsRefused(\Closure $malform): void
    {
        $this->expectException(CeremonyFailedException::class);

        $this->parser()->registration($malform($this->registration()));
    }

    /**
     * @return void
     */
    public function testAnAssertionIsReadIntoRawBytesAndAMissingUserHandleAsNull(): void
    {
        $response = $this->parser()->assertion($this->assertion());

        self::assertSame("\xfb\xff\xbf", $response->getCredentialId());
        self::assertSame('hello', $response->getClientDataJson());
        self::assertSame("\x00\x01\x02", $response->getAuthenticatorData());
        self::assertSame("\x03\x04\x05", $response->getSignature());
        self::assertNull($response->getUserHandle());
    }

    /**
     * @return void
     */
    public function testAnAssertionCarriesTheUserHandleTheBrowserSent(): void
    {
        $json = $this->assertion();
        $json['response']['userHandle'] = '-_-_';

        self::assertSame("\xfb\xff\xbf", $this->parser()->assertion($json)->getUserHandle());
    }

    /**
     * @return array<string, array{0: string, 1: mixed}>
     */
    public static function malformedAssertionFields(): array
    {
        return [
            'a missing signature' => ['signature', null],
            'a user handle that is not base64url' => ['userHandle', 'AA+C'],
        ];
    }

    /**
     * @param string $field
     * @param mixed $value
     * @return void
     */
    #[DataProvider('malformedAssertionFields')]
    public function testAnAssertionOfAnotherShapeIsRefused(string $field, mixed $value): void
    {
        $json = $this->assertion();
        $json['response'][$field] = $value;
        if ($value === null) {
            unset($json['response'][$field]);
        }
        $this->expectException(CeremonyFailedException::class);

        $this->parser()->assertion($json);
    }

    /**
     * @return ResponseParser
     */
    private function parser(): ResponseParser
    {
        return new ResponseParser(
            new Base64Url(),
            $this->generatedFactory(RegistrationResponseInterfaceFactory::class, RegistrationResponse::class),
            $this->generatedFactory(AssertionResponseInterfaceFactory::class, AssertionResponse::class)
        );
    }

    /**
     * A well-formed registration: id "\xfb\xff\xbf", client data "hello", attestation object 00 01 02
     *
     * @return array{id: string, rawId: string, type: string, response: array<string, mixed>}
     */
    private function registration(): array
    {
        return [
            'id' => '-_-_',
            'rawId' => '-_-_',
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => 'aGVsbG8',
                'attestationObject' => 'AAEC',
                'transports' => ['internal', 'hybrid'],
            ],
        ];
    }

    /**
     * A well-formed assertion with no user handle: id "\xfb\xff\xbf", client data "hello", authenticator data
     * 00 01 02, signature 03 04 05
     *
     * @return array{id: string, rawId: string, type: string, response: array<string, mixed>}
     */
    private function assertion(): array
    {
        return [
            'id' => '-_-_',
            'rawId' => '-_-_',
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => 'aGVsbG8',
                'authenticatorData' => 'AAEC',
                'signature' => 'AwQF',
                'userHandle' => null,
            ],
        ];
    }
}
