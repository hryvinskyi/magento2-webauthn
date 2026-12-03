/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * Binary values cross between the server and the browser as base64url without padding, the encoding the server
 * decodes strictly.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { base64url, bytes, utf8 } from './fake-browser.mjs';
import { loadClient } from './load-client.mjs';

test('bytes are written as base64url without padding, whatever the length of the last group', () => {
    const { toBase64Url, fromBase64Url } = loadClient();
    /** @type {Record<string, [ArrayBuffer, string]>} */
    const rows = {
        'two bytes left over': [utf8('hello'), 'aGVsbG8'],
        'one byte left over': [bytes(0xff), '_w'],
        'no byte left over, with both url-safe letters': [bytes(0xfb, 0xff, 0xbf), '-_-_']
    };

    for (const [row, [value, text]] of Object.entries(rows)) {
        assert.equal(toBase64Url(value), text, row);
        assert.deepEqual(fromBase64Url(text), value, row);
    }
});

test('every byte value is written with the letter base64url gives it, and reads back', () => {
    const { toBase64Url, fromBase64Url } = loadClient();
    const every = Uint8Array.from({ length: 256 }, (_, value) => value).buffer;

    const text = toBase64Url(every);

    assert.equal(text, base64url(every));
    assert.deepEqual(fromBase64Url(text), every);
});

test('a view over a larger buffer is written with only the bytes it covers', () => {
    const { toBase64Url } = loadClient();

    assert.equal(toBase64Url(new Uint8Array(bytes(0x09, 0x68, 0x69, 0x09), 1, 2)), 'aGk');
});

test('text that is not base64url without padding is refused as a contract error', () => {
    const { fromBase64Url, ContractError } = loadClient();
    const rows = {
        'padding': 'aGk=',
        'a letter of standard base64': 'ab+/',
        'a single letter in the last group': 'aGVsb',
        'bits set beyond the last byte': 'aGVsbG9'
    };

    for (const [row, text] of Object.entries(rows)) {
        assert.throws(
            () => fromBase64Url(text),
            (error) => error instanceof ContractError && error.path === '$',
            row
        );
    }
});
