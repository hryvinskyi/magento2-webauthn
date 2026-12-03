/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * A ceremony asks the browser through the port it is handed and never rejects: it resolves with the serialised
 * credential, or with the kind of failure a consumer picks its wording by.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
    assertion,
    base64url,
    browser,
    FakeCredentials,
    newCredential,
    publicKeyCredentialInterface,
    refusal,
    utf8
} from './fake-browser.mjs';
import { loadClient } from './load-client.mjs';

const CREATION = {
    rp: { id: 'shop.example', name: 'Example Shop' },
    user: { id: 'AQIDBA', name: 'ann@example.com', displayName: 'Ann Example' },
    challenge: 'aGVsbG8',
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    timeout: 300000,
    attestation: 'none',
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
    excludeCredentials: []
};

const REQUEST = { challenge: 'aGVsbG8', rpId: 'shop.example', timeout: 300000, userVerification: 'required' };

test('passkeys are supported only where the browser has both the credential container and PublicKeyCredential', () => {
    const { isSupported } = loadClient();
    const { credentials, port } = browser({});
    /** @type {Record<string, [import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort | null, boolean]>} */
    const rows = {
        'both': [port, true],
        'no port': [null, false],
        'no PublicKeyCredential': [{ credentials }, false],
        'no credential container': [{ PublicKeyCredential: publicKeyCredentialInterface(() => Promise.resolve(true)) }, false]
    };

    for (const [row, [given, supported]] of Object.entries(rows)) {
        assert.equal(isSupported(given), supported, row);
    }
});

test('a ceremony on a browser without passkeys ends as unsupported, and the browser is not asked', async () => {
    const { create, get } = loadClient();
    const credentials = new FakeCredentials({
        create: () => Promise.resolve(newCredential([])),
        get: () => Promise.resolve(assertion(null))
    });

    assert.deepEqual(await create({ credentials }, CREATION), { ok: false, kind: 'unsupported' });
    assert.deepEqual(await get(null, REQUEST, undefined, 'optional'), { ok: false, kind: 'unsupported' });
    assert.equal(credentials.created.length, 0);
});

test('a new passkey resolves with the serialised credential, the browser having had the decoded options and the signal', async () => {
    const { create } = loadClient();
    const { credentials, port } = browser({ create: () => Promise.resolve(newCredential(['internal'])) });
    const signal = new AbortController().signal;

    const result = await create(port, CREATION, signal);

    assert.deepEqual(result, {
        ok: true,
        value: {
            id: 'CQgH',
            rawId: 'CQgH',
            type: 'public-key',
            response: {
                clientDataJSON: base64url(utf8('{"type":"webauthn.create"}')),
                attestationObject: base64url(new Uint8Array([0xa3, 0x63, 0x66, 0x6d, 0x74]).buffer),
                transports: ['internal']
            }
        }
    });
    assert.equal(credentials.created[0]?.signal, signal);
    assert.deepEqual(credentials.created[0]?.publicKey?.challenge, utf8('hello'));
});

test('a sign-in resolves with the serialised assertion, the browser asked with the mediation given', async () => {
    const { get } = loadClient();

    for (const mediation of /** @type {const} */ (['optional', 'conditional'])) {
        const { credentials, port } = browser({ get: () => Promise.resolve(assertion(null)) });
        const signal = new AbortController().signal;

        const result = await get(port, REQUEST, signal, mediation);

        assert.deepEqual(result, {
            ok: true,
            value: {
                id: 'CQgH',
                rawId: 'CQgH',
                type: 'public-key',
                response: {
                    clientDataJSON: base64url(utf8('{"type":"webauthn.get"}')),
                    authenticatorData: base64url(new Uint8Array([0x49, 0x96, 0x0d, 0x05]).buffer),
                    signature: base64url(new Uint8Array([0x30, 0x45, 0x02, 0x20]).buffer),
                    userHandle: null
                }
            }
        }, mediation);
        assert.equal(credentials.requested[0]?.mediation, mediation, mediation);
        assert.equal(credentials.requested[0]?.signal, signal, mediation);
        assert.deepEqual(credentials.requested[0]?.publicKey?.challenge, utf8('hello'), mediation);
    }
});

test('each refusal of the browser ends the ceremony with its kind', async () => {
    const { create } = loadClient();
    /** @type {Record<string, [() => Promise<never>, string]>} */
    const rows = {
        'NotAllowedError': [refusal('NotAllowedError'), 'cancelled'],
        'InvalidStateError': [refusal('InvalidStateError'), 'already_registered'],
        'SecurityError': [refusal('SecurityError'), 'insecure'],
        'AbortError': [refusal('AbortError'), 'aborted'],
        'another DOMException': [refusal('NotSupportedError'), 'failed'],
        'an error that is no DOMException': [() => Promise.reject(new TypeError('Wrong dictionary.')), 'failed']
    };

    for (const [row, [answer, kind]] of Object.entries(rows)) {
        const { port } = browser({ create: answer });

        assert.deepEqual(await create(port, CREATION), { ok: false, kind }, row);
    }
});

test('a refusal during a sign-in ends it with the refusal\'s kind', async () => {
    const { get } = loadClient();
    const { port } = browser({ get: refusal('NotAllowedError') });

    assert.deepEqual(await get(port, REQUEST, undefined, 'optional'), { ok: false, kind: 'cancelled' });
});

test('a ceremony whose signal was aborted ends as aborted, whatever the browser rejects with', async () => {
    const { get } = loadClient();
    const controller = new AbortController();
    const { port } = browser({
        get: (options) => {
            controller.abort('the person started another sign-in');

            return Promise.reject(options.signal?.reason);
        }
    });

    assert.deepEqual(await get(port, REQUEST, controller.signal, 'conditional'), { ok: false, kind: 'aborted' });
});

test('options of the wrong shape fail the ceremony without asking the browser', async () => {
    const { create, get } = loadClient();
    const { credentials, port } = browser({
        create: () => Promise.resolve(newCredential([])),
        get: () => Promise.resolve(assertion(null))
    });

    assert.deepEqual(await create(port, { ...CREATION, challenge: 'aGk=' }), { ok: false, kind: 'failed' });
    assert.deepEqual(await get(port, { ...REQUEST, challenge: null }, undefined, 'optional'), { ok: false, kind: 'failed' });
    assert.equal(credentials.created.length + credentials.requested.length, 0);
});

test('a browser that answers without a credential fails the ceremony', async () => {
    const { create } = loadClient();
    const { port } = browser({ create: () => Promise.resolve(null) });

    assert.deepEqual(await create(port, CREATION), { ok: false, kind: 'failed' });
});

test('passkey autofill is available only when the browser says so, and a question it cannot answer is a no', async () => {
    const { isConditionalMediationAvailable } = loadClient();
    const { credentials } = browser({});
    /** @type {Record<string, [import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort | null, boolean]>} */
    const rows = {
        'the browser says yes': [
            { credentials, PublicKeyCredential: publicKeyCredentialInterface(() => Promise.resolve(true)) },
            true
        ],
        'the browser says no': [
            { credentials, PublicKeyCredential: publicKeyCredentialInterface(() => Promise.resolve(false)) },
            false
        ],
        'the browser cannot be asked': [{ credentials, PublicKeyCredential: {} }, false],
        'the question fails': [
            { credentials, PublicKeyCredential: publicKeyCredentialInterface(() => Promise.reject(new Error('No.'))) },
            false
        ],
        'no port': [null, false]
    };

    for (const [row, [given, available]] of Object.entries(rows)) {
        assert.equal(await isConditionalMediationAvailable(given), available, row);
    }
});
