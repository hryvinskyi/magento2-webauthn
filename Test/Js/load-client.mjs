/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * Loads the client the way RequireJS runs it: the file is called as a function of a `define` that keeps what the
 * module's factory returns. The file runs in the test's own realm, so its buffers and errors compare with the
 * test's own like any other value, and it sees no `window`, `navigator` or `PublicKeyCredential`.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const SOURCE = fileURLToPath(new URL('../../view/base/web/js/webauthn-client.js', import.meta.url));

/**
 * The module the client's factory returns
 *
 * @returns {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnClient}
 */
export function loadClient() {
    /** @type {unknown} */
    let exported;
    /**
     * @param {readonly string[]} dependencies
     * @param {() => unknown} factory
     */
    const define = (dependencies, factory) => {
        if (dependencies.length !== 0) {
            throw new Error('The client must not depend on other modules; it asks for ' + dependencies.join(', '));
        }
        exported = factory();
    };
    vm.compileFunction(readFileSync(SOURCE, 'utf8'), ['define'], { filename: SOURCE })(define);
    if (typeof exported !== 'object' || exported === null) {
        throw new Error('The client defined no module');
    }

    return /** @type {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnClient} */ (exported);
}
