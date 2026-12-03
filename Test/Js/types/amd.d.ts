/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

/*
 * The page's module loader, as far as the client's own source uses it: the client asks for no other module.
 */

/** Declares a module of the page's RequireJS: it depends on nothing, and the factory's answer is the module */
declare function define(dependencies: readonly [], factory: () => unknown): void;
