<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model;

use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;
use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterfaceFactory;
use Hryvinskyi\WebAuthn\Api\RelyingPartyResolverInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Exception\LocalizedException;
use Magento\Store\Model\ScopeInterface;

/**
 * The relying party of a store view, from its secure URLs
 *
 * The id is the host of the secure base URL. The origins are those of the secure base URL and of the secure link
 * URL, each once, written as a browser reports an origin: scheme and host in lower case, the port only when it is
 * not the scheme's default. The name is the configured relying-party name, else the store's name, else the host.
 */
class RelyingPartyResolver implements RelyingPartyResolverInterface
{
    private const XML_PATH_RP_NAME = 'webauthn/general/rp_name';
    private const XML_PATH_SECURE_BASE_URL = 'web/secure/base_url';
    private const XML_PATH_SECURE_LINK_URL = 'web/secure/base_link_url';
    private const XML_PATH_STORE_NAME = 'general/store_information/name';
    private const DEFAULT_PORTS = ['https' => 443, 'http' => 80];

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param RelyingPartyInterfaceFactory $relyingPartyFactory
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly RelyingPartyInterfaceFactory $relyingPartyFactory
    ) {
    }

    /**
     * @inheritDoc
     */
    public function forStore(int $storeId): RelyingPartyInterface
    {
        $base = $this->originOf($this->value(self::XML_PATH_SECURE_BASE_URL, $storeId));
        if ($base === null) {
            throw new LocalizedException(
                __('The secure base URL of store view %1 names no host, so passkeys cannot be used there.', $storeId)
            );
        }
        [$baseOrigin, $host] = $base;
        $link = $this->originOf($this->value(self::XML_PATH_SECURE_LINK_URL, $storeId));
        $origins = $link === null ? [$baseOrigin] : array_values(array_unique([$baseOrigin, $link[0]]));

        return $this->relyingPartyFactory->create([
            'id' => $host,
            'name' => $this->name($storeId, $host),
            'origins' => $origins,
        ]);
    }

    /**
     * Write the origin of a URL as a browser reports it, with its host; null for a URL without a scheme or a host
     *
     * @param string $url
     * @return array{0: string, 1: string}|null the origin and the host
     */
    private function originOf(string $url): ?array
    {
        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = strtolower((string)($parts['host'] ?? ''));
        if ($scheme === '' || $host === '') {
            return null;
        }
        $port = $parts['port'] ?? null;
        if ($port === null || $port === (self::DEFAULT_PORTS[$scheme] ?? null)) {
            return [$scheme . '://' . $host, $host];
        }

        return [$scheme . '://' . $host . ':' . $port, $host];
    }

    /**
     * The first name of the fallback chain that is not blank
     *
     * @param int $storeId
     * @param string $host
     * @return string
     */
    private function name(int $storeId, string $host): string
    {
        foreach ([self::XML_PATH_RP_NAME, self::XML_PATH_STORE_NAME] as $path) {
            $name = trim($this->value($path, $storeId));
            if ($name !== '') {
                return $name;
            }
        }

        return $host;
    }

    /**
     * Read a store-view value as text; an unset or non-text value reads as empty
     *
     * @param string $path
     * @param int $storeId
     * @return string
     */
    private function value(string $path, int $storeId): string
    {
        $value = $this->scopeConfig->getValue($path, ScopeInterface::SCOPE_STORE, $storeId);

        return is_scalar($value) ? (string)$value : '';
    }
}
