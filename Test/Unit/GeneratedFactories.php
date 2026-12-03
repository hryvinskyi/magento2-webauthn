<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Unit;

use PHPUnit\Framework\MockObject\MockObject;

/**
 * Stands a factory the platform generates in for a unit test: `create($data)` builds the class from the data by
 * constructor parameter name, as the object manager does, so a key that names no parameter fails here too
 */
trait GeneratedFactories
{
    /**
     * Build a stand-in for a generated factory
     *
     * @template TFactory of object
     * @param class-string<TFactory> $factoryClass
     * @param class-string $builtClass
     * @return TFactory&MockObject
     */
    private function generatedFactory(string $factoryClass, string $builtClass): MockObject
    {
        $factory = $this->getMockBuilder($factoryClass)->disableOriginalConstructor()->onlyMethods(['create'])
            ->getMock();
        $factory->method('create')->willReturnCallback(
            static fn (array $data = []): object => (new \ReflectionClass($builtClass))->newInstanceArgs($data)
        );

        return $factory;
    }
}
