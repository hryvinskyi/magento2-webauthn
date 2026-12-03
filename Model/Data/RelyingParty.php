<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Model\Data;

use Hryvinskyi\WebAuthn\Api\Data\RelyingPartyInterface;

/**
 * A relying party, read from a store view's configuration
 */
class RelyingParty implements RelyingPartyInterface
{
    /**
     * @param string $id
     * @param string $name
     * @param list<string> $origins
     */
    public function __construct(
        private readonly string $id,
        private readonly string $name,
        private readonly array $origins
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getId(): string
    {
        return $this->id;
    }

    /**
     * @inheritDoc
     */
    public function getName(): string
    {
        return $this->name;
    }

    /**
     * @inheritDoc
     */
    public function getOrigins(): array
    {
        return $this->origins;
    }
}
