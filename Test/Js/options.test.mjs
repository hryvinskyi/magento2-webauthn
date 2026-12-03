/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * The server's options become the browser's: the challenge, the user handle and every credential id arrive as
 * base64url and leave as bytes, every other member as the server sent it. An answer of the wrong shape is refused
 * naming the member, so that it never reaches the browser.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bytes, utf8 } from './fake-browser.mjs';
import { loadClient } from './load-client.mjs';

/** Creation options as the server's builder writes them */
function creationJson() {
    return {
        rp: { id: 'shop.example', name: 'Example Shop' },
        user: { id: 'AQIDBA', name: 'ann@example.com', displayName: 'Ann Example' },
        challenge: 'aGVsbG8',
        pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -8 },
            { type: 'public-key', alg: -257 }
        ],
        timeout: 300000,
        attestation: 'none',
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        excludeCredentials: [{ type: 'public-key', id: 'CQgH' }, { type: 'public-key', id: 'BgUE' }]
    };
}

/** Request options as the server's builder writes them for a discoverable sign-in (no address typed) */
function discoverableRequestJson() {
    return { challenge: 'aGVsbG8', rpId: 'shop.example', timeout: 300000, userVerification: 'required' };
}

test('creation options carry the decoded bytes in their binary members and every other member as sent', () => {
    const { toCreationOptions } = loadClient();

    assert.deepEqual(toCreationOptions(creationJson()), {
        rp: { id: 'shop.example', name: 'Example Shop' },
        user: { id: bytes(1, 2, 3, 4), name: 'ann@example.com', displayName: 'Ann Example' },
        challenge: utf8('hello'),
        pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -8 },
            { type: 'public-key', alg: -257 }
        ],
        timeout: 300000,
        attestation: 'none',
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        excludeCredentials: [{ type: 'public-key', id: bytes(9, 8, 7) }, { type: 'public-key', id: bytes(6, 5, 4) }]
    });
});

test('creation options of the wrong shape are refused naming the member', () => {
    const { toCreationOptions, ContractError } = loadClient();
    /** @type {Record<string, [unknown, string]>} */
    const rows = {
        'not an object': [[creationJson()], '$'],
        'no challenge': [{ ...creationJson(), challenge: undefined }, '$.challenge'],
        'a user handle that is not base64url': [{ ...creationJson(), user: { ...creationJson().user, id: 'AQ==' } }, '$.user.id'],
        'a text member missing': [{ ...creationJson(), rp: { id: 'shop.example' } }, '$.rp.name'],
        'a list that is not a list': [{ ...creationJson(), excludeCredentials: 'CQgH' }, '$.excludeCredentials'],
        'a credential id deeper in a list that is not base64url': [
            { ...creationJson(), excludeCredentials: [{ type: 'public-key', id: 'CQgH' }, { type: 'public-key', id: 'B' }] },
            '$.excludeCredentials[1].id'
        ],
        'an algorithm that is not a whole number': [
            { ...creationJson(), pubKeyCredParams: [{ type: 'public-key', alg: -7.5 }] },
            '$.pubKeyCredParams[0].alg'
        ],
        'a value outside its closed set': [{ ...creationJson(), attestation: 'some' }, '$.attestation'],
        'a flag that is not true or false': [
            { ...creationJson(), authenticatorSelection: { ...creationJson().authenticatorSelection, requireResidentKey: 'yes' } },
            '$.authenticatorSelection.requireResidentKey'
        ]
    };

    for (const [row, [json, path]] of Object.entries(rows)) {
        assert.throws(
            () => toCreationOptions(json),
            (error) => error instanceof ContractError && error.path === path,
            row
        );
    }
});

test('request options carry the decoded credential ids of a known account, and none for a discoverable sign-in', () => {
    const { toRequestOptions } = loadClient();
    const expected = { challenge: utf8('hello'), rpId: 'shop.example', timeout: 300000, userVerification: 'required' };
    /** @type {Record<string, [unknown, object]>} */
    const rows = {
        'a known account': [
            { ...discoverableRequestJson(), allowCredentials: [{ type: 'public-key', id: 'CQgH' }] },
            { ...expected, allowCredentials: [{ type: 'public-key', id: bytes(9, 8, 7) }] }
        ],
        'a discoverable sign-in': [discoverableRequestJson(), expected]
    };

    for (const [row, [json, options]] of Object.entries(rows)) {
        assert.deepEqual(toRequestOptions(json), options, row);
    }
});

test('request options without a challenge are refused naming it', () => {
    const { toRequestOptions, ContractError } = loadClient();

    assert.throws(
        () => toRequestOptions({ ...discoverableRequestJson(), challenge: 42 }),
        (error) => error instanceof ContractError && error.path === '$.challenge'
    );
});
