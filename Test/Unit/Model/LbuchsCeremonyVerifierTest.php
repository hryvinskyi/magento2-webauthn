<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Api\Data\AssertionResultInterface;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResultInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\AssertionResponseInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\RegisteredCredentialInterface;
use Hryvinskyi\WebAuthn\Api\Data\RegisteredCredentialInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Data\RegistrationResponseInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\Exception\CeremonyFailedException;
use Hryvinskyi\WebAuthn\Model\Base64Url;
use Hryvinskyi\WebAuthn\Model\CreationOptionsBuilder;
use Hryvinskyi\WebAuthn\Model\Data\AssertionResponse;
use Hryvinskyi\WebAuthn\Model\Data\AssertionResult;
use Hryvinskyi\WebAuthn\Model\Data\RegisteredCredential;
use Hryvinskyi\WebAuthn\Model\Data\RegistrationResponse;
use Hryvinskyi\WebAuthn\Model\Data\RelyingParty;
use Hryvinskyi\WebAuthn\Model\Data\StoredCredential;
use Hryvinskyi\WebAuthn\Model\Data\UserEntity;
use Hryvinskyi\WebAuthn\Model\LbuchsCeremonyVerifier;
use Hryvinskyi\WebAuthn\Model\RequestOptionsBuilder;
use Hryvinskyi\WebAuthn\Model\ResponseParser;
use Hryvinskyi\WebAuthn\Test\Fixture\SoftwareAuthenticator;
use Hryvinskyi\WebAuthn\Test\Unit\GeneratedFactories;
use Hryvinskyi\WebAuthn\Test\Unit\LowerCaseNamespaceFactories;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A ceremony is verified with the real library against a software passkey: the origin must be one the relying
 * party lists, the device must have verified the person and signed for this relying party with the stored key over
 * the kept challenge, and a signature counter that does not grow refuses the passkey unless both counters are zero
 */
class LbuchsCeremonyVerifierTest extends TestCase
{
    use GeneratedFactories;

    private const ORIGIN = 'https://shop.example.com';

    /**
     * An origin the relying party does not list, though its host is the relying party's
     */
    private const UNLISTED_ORIGIN = 'https://shop.example.com:8443';

    /**
     * @var RelyingParty
     */
    private RelyingParty $rp;

    /**
     * @var string
     */
    private string $challenge;

    /**
     * @return void
     */
    public static function setUpBeforeClass(): void
    {
        LowerCaseNamespaceFactories::register();
    }

    /**
     * @return void
     */
    protected function setUp(): void
    {
        $this->rp = new RelyingParty('shop.example.com', 'Example Shop', [self::ORIGIN]);
        $this->challenge = random_bytes(32);
    }

    /**
     * @return void
     */
    public function testAVerifiedRegistrationYieldsTheCredentialToStore(): void
    {
        $device = (new SoftwareAuthenticator(self::ORIGIN))->setCounter(7);

        $credential = $this->register($device->create($this->creationOptions()));

        self::assertSame($device->getCredentialId(), $credential->getCredentialId());
        self::assertSame($this->normalisedPem($device->getPublicKeyPem()), $this->normalisedPem(
            $credential->getPublicKeyPem()
        ));
        self::assertSame(7, $credential->getSignCount());
        self::assertSame(str_repeat('0', 32), $credential->getAaguid());
        self::assertSame(['internal'], $credential->getTransports());
        self::assertTrue($credential->isUserVerified());
    }

    /**
     * @return array<string, array{0: \Closure(SoftwareAuthenticator): SoftwareAuthenticator, 1: bool, 2: string}>
     */
    public static function refusedRegistrations(): array
    {
        return [
            'an origin the relying party does not list' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator =>
                    $device->setOrigin(self::UNLISTED_ORIGIN),
                false,
                'origin',
            ],
            'a device that did not verify the person' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator => $device->setUserVerified(false),
                false,
                'verif',
            ],
            'an announced id other than the attested one' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator => $device,
                true,
                'credential id',
            ],
        ];
    }

    /**
     * @param \Closure(SoftwareAuthenticator): SoftwareAuthenticator $configure
     * @param bool $announceAnotherId
     * @param string $cause
     * @return void
     */
    #[DataProvider('refusedRegistrations')]
    public function testARegistrationIsRefused(\Closure $configure, bool $announceAnotherId, string $cause): void
    {
        $device = new SoftwareAuthenticator(self::ORIGIN);
        $configure($device);
        $json = $device->create($this->creationOptions());
        if ($announceAnotherId) {
            $json['id'] = $json['rawId'] = (new Base64Url())->encode(random_bytes(16));
        }

        $this->assertRefusedFor($cause, fn () => $this->register($json));
    }

    /**
     * @return void
     */
    public function testAVerifiedAssertionYieldsTheNewCounter(): void
    {
        $device = (new SoftwareAuthenticator(self::ORIGIN))->setCounter(6)->setUserHandle(str_repeat("\x07", 32));

        $result = $this->assert($device, $this->stored($device, 5));

        self::assertSame($device->getCredentialId(), $result->getCredentialId());
        self::assertSame(6, $result->getSignCount());
        self::assertTrue($result->isUserVerified());
        self::assertSame(str_repeat("\x07", 32), $result->getUserHandle());
    }

    /**
     * @return void
     */
    public function testADeviceThatCountsNothingIsAcceptedWhileBothCountersAreZero(): void
    {
        $device = (new SoftwareAuthenticator(self::ORIGIN))->setCounter(0);

        self::assertSame(0, $this->assert($device, $this->stored($device, 0))->getSignCount());
    }

    /**
     * @return array<string, array{0: \Closure(SoftwareAuthenticator): SoftwareAuthenticator, 1: int, 2: bool,
     *     3: string}>
     */
    public static function refusedAssertions(): array
    {
        return [
            'a challenge other than the one kept' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator => $device,
                0,
                true,
                'challenge',
            ],
            'an origin the relying party does not list' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator =>
                    $device->setOrigin(self::UNLISTED_ORIGIN),
                0,
                false,
                'origin',
            ],
            'a device that did not verify the person' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator => $device->setUserVerified(false),
                0,
                false,
                'verif',
            ],
            'a signature for another relying party' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator =>
                    $device->signForRpId('elsewhere.example.com'),
                0,
                false,
                'rpid',
            ],
            'a signature by another key' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator =>
                    new SoftwareAuthenticator(self::ORIGIN, $device->getCredentialId()),
                0,
                false,
                'signature',
            ],
            'a counter that did not grow' => [
                static fn (SoftwareAuthenticator $device): SoftwareAuthenticator => $device->setCounter(5),
                5,
                false,
                'counter',
            ],
        ];
    }

    /**
     * @param \Closure(SoftwareAuthenticator): SoftwareAuthenticator $answeringDevice
     * @param int $storedCount
     * @param bool $staleChallenge
     * @param string $cause
     * @return void
     */
    #[DataProvider('refusedAssertions')]
    public function testAnAssertionIsRefused(
        \Closure $answeringDevice,
        int $storedCount,
        bool $staleChallenge,
        string $cause
    ): void {
        $owner = new SoftwareAuthenticator(self::ORIGIN);
        $stored = $this->stored($owner, $storedCount);
        $device = $answeringDevice($owner);
        $optionsChallenge = $staleChallenge ? random_bytes(32) : $this->challenge;

        $this->assertRefusedFor($cause, fn () => $this->assert($device, $stored, $optionsChallenge));
    }

    /**
     * Verify the registration a device answered
     *
     * @param array<mixed> $json
     * @return RegisteredCredentialInterface
     */
    private function register(array $json): RegisteredCredentialInterface
    {
        return $this->verifier()->verifyRegistration($this->rp, $this->challenge, $this->parser()->registration($json));
    }

    /**
     * Have the device answer request options and verify its assertion against the stored credential
     *
     * @param SoftwareAuthenticator $device
     * @param StoredCredential $stored
     * @param string|null $optionsChallenge the challenge the options carry; the kept one when null
     * @return AssertionResultInterface
     */
    private function assert(
        SoftwareAuthenticator $device,
        StoredCredential $stored,
        ?string $optionsChallenge = null
    ): AssertionResultInterface {
        $options = (new RequestOptionsBuilder(new Base64Url()))->build(
            $this->rp,
            $optionsChallenge ?? $this->challenge,
            []
        );

        return $this->verifier()->verifyAssertion(
            $this->rp,
            $this->challenge,
            $this->parser()->assertion($device->get($options)),
            $stored
        );
    }

    /**
     * The credential as its consumer stored it from the device
     *
     * @param SoftwareAuthenticator $device
     * @param int $signCount
     * @return StoredCredential
     */
    private function stored(SoftwareAuthenticator $device, int $signCount): StoredCredential
    {
        return new StoredCredential($device->getCredentialId(), $device->getPublicKeyPem(), $signCount);
    }

    /**
     * @return array<string, mixed>
     */
    private function creationOptions(): array
    {
        return (new CreationOptionsBuilder(new Base64Url()))->build(
            $this->rp,
            new UserEntity(str_repeat("\x07", 32), 'ann@example.com', 'Ann Example'),
            $this->challenge,
            []
        );
    }

    /**
     * Assert that the ceremony is refused, and that its technical reason is the expected one
     *
     * @param string $cause a word of the technical reason
     * @param \Closure(): mixed $ceremony
     * @return void
     */
    private function assertRefusedFor(string $cause, \Closure $ceremony): void
    {
        try {
            $ceremony();
        } catch (CeremonyFailedException $refusal) {
            self::assertSame('The passkey could not be verified.', $refusal->getMessage());
            self::assertNotNull($refusal->getPrevious());
            self::assertStringContainsStringIgnoringCase($cause, $refusal->getPrevious()->getMessage());

            return;
        }
        self::fail('The ceremony was not refused.');
    }

    /**
     * @param string $pem
     * @return string
     */
    private function normalisedPem(string $pem): string
    {
        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);

        return $details === false || !is_string($details['key'] ?? null) ? '' : $details['key'];
    }

    /**
     * @return LbuchsCeremonyVerifier
     */
    private function verifier(): LbuchsCeremonyVerifier
    {
        return new LbuchsCeremonyVerifier(
            $this->generatedFactory(WebAuthnFactory::class, WebAuthn::class),
            $this->generatedFactory(RegisteredCredentialInterfaceFactory::class, RegisteredCredential::class),
            $this->generatedFactory(AssertionResultInterfaceFactory::class, AssertionResult::class)
        );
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
}
