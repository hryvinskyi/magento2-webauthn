<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit\Model;

use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterfaceFactory;
use Hryvinskyi\WebAuthn\Model\Data\RelyingParty;
use Hryvinskyi\WebAuthn\Model\RelyingPartyResolver;
use Hryvinskyi\WebAuthn\Test\Unit\GeneratedFactories;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A store view's relying party is the host of its secure base URL; its origins are the secure base URL and the
 * secure link URL, each once; its name is the configured relying-party name, else the store's name, else the host
 */
class RelyingPartyResolverTest extends TestCase
{
    use GeneratedFactories;

    private const STORE_ID = 3;

    /**
     * @return void
     */
    public function testTheIdIsTheHostAndTwoUrlsOfOneOriginGiveItOnce(): void
    {
        $rp = $this->resolve([
            'web/secure/base_url' => 'https://Shop.Example.com/',
            'web/secure/base_link_url' => 'https://shop.example.com:443/en/',
        ]);

        self::assertSame('shop.example.com', $rp->getId());
        self::assertSame(['https://shop.example.com'], $rp->getOrigins());
    }

    /**
     * @return void
     */
    public function testALinkUrlOnAnotherPortIsASecondOrigin(): void
    {
        $rp = $this->resolve([
            'web/secure/base_url' => 'https://shop.example.com/',
            'web/secure/base_link_url' => 'https://shop.example.com:8443/',
        ]);

        self::assertSame(['https://shop.example.com', 'https://shop.example.com:8443'], $rp->getOrigins());
    }

    /**
     * @return array<string, array{0: string|null, 1: string|null, 2: string}>
     */
    public static function names(): array
    {
        return [
            'the configured relying-party name' => ['Passkeys at Example', 'Example Store', 'Passkeys at Example'],
            'no relying-party name: the store name' => [null, 'Example Store', 'Example Store'],
            'neither: the host' => ['', '  ', 'shop.example.com'],
        ];
    }

    /**
     * @param string|null $rpName
     * @param string|null $storeName
     * @param string $expected
     * @return void
     */
    #[DataProvider('names')]
    public function testTheNameFallsBackFromTheRelyingPartyNameToTheStoreNameToTheHost(
        ?string $rpName,
        ?string $storeName,
        string $expected
    ): void {
        $rp = $this->resolve([
            'web/secure/base_url' => 'https://shop.example.com/',
            'web/secure/base_link_url' => 'https://shop.example.com/',
            'webauthn/general/rp_name' => $rpName,
            'general/store_information/name' => $storeName,
        ]);

        self::assertSame($expected, $rp->getName());
    }

    /**
     * @return void
     */
    public function testABaseUrlWithoutAHostIsRefused(): void
    {
        $this->expectException(LocalizedException::class);

        $this->resolve(['web/secure/base_url' => 'not a url', 'web/secure/base_link_url' => 'not a url']);
    }

    /**
     * Resolve the relying party of the store view from the given store-scope values
     *
     * @param array<string, string|null> $storeValues
     * @return RelyingPartyInterface
     */
    private function resolve(array $storeValues): RelyingPartyInterface
    {
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            static fn (string $path, string $scope = 'default', mixed $code = null): ?string =>
                $scope === 'store' && $code === self::STORE_ID ? ($storeValues[$path] ?? null) : null
        );
        $resolver = new RelyingPartyResolver(
            $scopeConfig,
            $this->generatedFactory(RelyingPartyInterfaceFactory::class, RelyingParty::class)
        );

        return $resolver->forStore(self::STORE_ID);
    }
}
