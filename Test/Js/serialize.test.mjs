/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * What the authenticator returns becomes the JSON the server's parser reads: the browser's id as it is, every
 * binary value as base64url.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertion, base64url, bytes, newCredential, utf8 } from './fake-browser.mjs';
import { loadClient } from './load-client.mjs';

test('a new credential is written with its binary values as base64url and the transports the browser lists', () => {
    const { serializeRegistration } = loadClient();
    /** @type {Record<string, [string[] | undefined, string[]]>} */
    const rows = {
        'a browser that lists the transports': [['internal', 'hybrid'], ['internal', 'hybrid']],
        'a browser that cannot list them': [undefined, []]
    };

    for (const [row, [listed, transports]] of Object.entries(rows)) {
        assert.deepEqual(serializeRegistration(newCredential(listed)), {
            id: 'CQgH',
            rawId: 'CQgH',
            type: 'public-key',
            response: {
                clientDataJSON: base64url(utf8('{"type":"webauthn.create"}')),
                attestationObject: base64url(bytes(0xa3, 0x63, 0x66, 0x6d, 0x74)),
                transports
            }
        }, row);
    }
});

test('an assertion is written with its binary values as base64url, and a null user handle when it has none', () => {
    const { serializeAssertion } = loadClient();
    /** @type {Record<string, [ArrayBuffer | null, string | null]>} */
    const rows = {
        'with a user handle': [bytes(1, 2, 3, 4), 'AQIDBA'],
        'without one': [null, null]
    };

    for (const [row, [handle, userHandle]] of Object.entries(rows)) {
        assert.deepEqual(serializeAssertion(assertion(handle)), {
            id: 'CQgH',
            rawId: 'CQgH',
            type: 'public-key',
            response: {
                clientDataJSON: base64url(utf8('{"type":"webauthn.get"}')),
                authenticatorData: base64url(bytes(0x49, 0x96, 0x0d, 0x05)),
                signature: base64url(bytes(0x30, 0x45, 0x02, 0x20)),
                userHandle
            }
        }, row);
    }
});
