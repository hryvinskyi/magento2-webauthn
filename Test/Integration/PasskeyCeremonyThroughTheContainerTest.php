<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Integration;

use Hryvinskyi\WebAuthn\Api\CeremonyVerifierInterface;
use Hryvinskyi\WebAuthn\Api\ChallengeGeneratorInterface;
use Hryvinskyi\WebAuthn\Api\CreationOptionsBuilderInterface;
use Hryvinskyi\WebAuthn\Api\RelyingPartyResolverInterface;
use Hryvinskyi\WebAuthn\Api\RequestOptionsBuilderInterface;
use Hryvinskyi\WebAuthn\Api\ResponseParserInterface;
use Hryvinskyi\WebAuthn\Api\StoredCredentialFactoryInterface;
use Hryvinskyi\WebAuthn\Api\UserEntityFactoryInterface;
use Hryvinskyi\WebAuthn\Test\Fixture\SoftwareAuthenticator;
use Magento\Store\Model\StoreManagerInterface;
use Magento\TestFramework\Fixture\Config;
use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\TestCase;

/**
 * A passkey registered and then used through the services the container builds: the relying party comes from the
 * store view's configuration, and every factory the platform generates, the library's included, receives the
 * arguments its class takes
 */
class PasskeyCeremonyThroughTheContainerTest extends TestCase
{
    private const ORIGIN = 'https://passkeys.example.test';

    /**
     * @return void
     */
    #[Config('web/secure/base_url', self::ORIGIN . '/', 'store', 'default')]
    #[Config('web/secure/base_link_url', self::ORIGIN . '/index.php/', 'store', 'default')]
    #[Config('webauthn/general/rp_name', 'Example Passkeys', 'store', 'default')]
    public function testAPasskeyRegisteredForTheStoreViewSignsInWithItsUserHandle(): void
    {
        $storeId = (int)$this->service(StoreManagerInterface::class)->getStore('default')->getId();
        $rp = $this->service(RelyingPartyResolverInterface::class)->forStore($storeId);
        self::assertSame('passkeys.example.test', $rp->getId());
        self::assertSame('Example Passkeys', $rp->getName());
        self::assertSame([self::ORIGIN], $rp->getOrigins());
        $challenges = $this->service(ChallengeGeneratorInterface::class);
        $parser = $this->service(ResponseParserInterface::class);
        $verifier = $this->service(CeremonyVerifierInterface::class);
        $handle = random_bytes(32);
        $device = new SoftwareAuthenticator(self::ORIGIN);

        $challenge = $challenges->generate();
        $registered = $verifier->verifyRegistration($rp, $challenge, $parser->registration($device->create(
            $this->service(CreationOptionsBuilderInterface::class)->build(
                $rp,
                $this->service(UserEntityFactoryInterface::class)->create($handle, 'ann@example.com', 'Ann Example'),
                $challenge,
                []
            )
        )));
        $challenge = $challenges->generate();
        $result = $verifier->verifyAssertion(
            $rp,
            $challenge,
            $parser->assertion($device->get(
                $this->service(RequestOptionsBuilderInterface::class)->build($rp, $challenge, [])
            )),
            $this->service(StoredCredentialFactoryInterface::class)->create(
                $registered->getCredentialId(),
                $registered->getPublicKeyPem(),
                $registered->getSignCount()
            )
        );

        self::assertSame($device->getCredentialId(), $result->getCredentialId());
        self::assertSame($handle, $result->getUserHandle());
    }

    /**
     * Get a service from the application's container
     *
     * @template TService of object
     * @param class-string<TService> $type
     * @return TService
     */
    private function service(string $type): object
    {
        $service = Bootstrap::getObjectManager()->get($type);
        self::assertInstanceOf($type, $service);

        return $service;
    }
}
