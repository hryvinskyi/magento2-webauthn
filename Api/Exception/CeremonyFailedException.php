<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Api\Exception;

use Magento\Framework\Exception\LocalizedException;

/**
 * A ceremony that could not be verified
 *
 * Its message is the same for every reason and may be shown to the person. The technical reason is the cause
 * (`getPrevious()`), for a log, never for a person.
 *
 * @api
 */
class CeremonyFailedException extends LocalizedException
{
    /**
     * @param \Exception|null $cause the technical reason
     */
    public function __construct(?\Exception $cause = null)
    {
        parent::__construct(__('The passkey could not be verified.'), $cause);
    }
}
