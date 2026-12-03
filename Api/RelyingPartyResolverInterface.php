<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api;

use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;

/**
 * The relying party of a store view
 *
 * @api
 */
interface RelyingPartyResolverInterface
{
    /**
     * Get the relying party a ceremony on the store view runs for
     *
     * @param int $storeId
     * @return RelyingPartyInterface
     * @throws \Magento\Framework\Exception\LocalizedException when the store's secure base URL names no host
     */
    public function forStore(int $storeId): RelyingPartyInterface;
}
