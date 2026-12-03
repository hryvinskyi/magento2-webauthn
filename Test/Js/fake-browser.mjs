/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * The browser's half of a ceremony, as the client's port sees it: a credential container that records what it was
 * asked and answers what the test tells it to, the PublicKeyCredential interface object, and the credentials an
 * authenticator returns. Like the browser's own, the container's methods and the interface object's static method
 * reject when they run on another `this` ("Illegal invocation"), so a client that detaches them fails here as it
 * would in a page.
 */

/**
 * @param {number[]} values
 * @returns {ArrayBuffer}
 */
export function bytes(...values) {
    return Uint8Array.from(values).buffer;
}

/**
 * The UTF-8 bytes of a text
 *
 * @param {string} value
 * @returns {ArrayBuffer}
 */
export function utf8(value) {
    return new TextEncoder().encode(value).buffer;
}

/**
 * Base64url of bytes, by Node's own encoder: the oracle the client's encoding is held to
 *
 * @param {ArrayBuffer} buffer
 * @returns {string}
 */
export function base64url(buffer) {
    return Buffer.from(buffer).toString('base64url');
}

/**
 * @param {string} name
 * @returns {() => Promise<never>}
 */
export function refusal(name) {
    return () => Promise.reject(new DOMException('The browser refused.', name));
}

export class FakeCredentials {
    /**
     * @param {{
     *     create?: (options: CredentialCreationOptions) => Promise<Credential | null>,
     *     get?: (options: CredentialRequestOptions) => Promise<Credential | null>
     * }} answers
     */
    constructor(answers) {
        this.answers = answers;
        /** @type {CredentialCreationOptions[]} */
        this.created = [];
        /** @type {CredentialRequestOptions[]} */
        this.requested = [];
    }

    /**
     * @param {CredentialCreationOptions} [options]
     * @returns {Promise<Credential | null>}
     */
    create(options) {
        if (!(this instanceof FakeCredentials)) {
            return Promise.reject(new TypeError('Illegal invocation'));
        }
        const answer = this.answers.create;
        if (options === undefined || answer === undefined) {
            return Promise.reject(new Error('The test expected no registration'));
        }
        this.created.push(options);

        return answer(options);
    }

    /**
     * @param {CredentialRequestOptions} [options]
     * @returns {Promise<Credential | null>}
     */
    get(options) {
        if (!(this instanceof FakeCredentials)) {
            return Promise.reject(new TypeError('Illegal invocation'));
        }
        const answer = this.answers.get;
        if (options === undefined || answer === undefined) {
            return Promise.reject(new Error('The test expected no sign-in'));
        }
        this.requested.push(options);

        return answer(options);
    }
}

/**
 * The PublicKeyCredential interface object, whose conditional-mediation check answers what `availability` does
 *
 * @param {() => Promise<boolean>} availability
 * @returns {{ isConditionalMediationAvailable: () => Promise<boolean> }}
 */
export function publicKeyCredentialInterface(availability) {
    const object = {
        /** @returns {Promise<boolean>} */
        isConditionalMediationAvailable() {
            if (this !== object) {
                return Promise.reject(new TypeError('Illegal invocation'));
            }

            return availability();
        }
    };

    return object;
}

/**
 * A browser with passkeys
 *
 * @param {ConstructorParameters<typeof FakeCredentials>[0]} answers
 * @returns {{ credentials: FakeCredentials, port: import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort }}
 */
export function browser(answers) {
    const credentials = new FakeCredentials(answers);

    return {
        credentials,
        port: { credentials, PublicKeyCredential: publicKeyCredentialInterface(() => Promise.resolve(true)) }
    };
}

/**
 * @param {AuthenticatorResponse} response
 * @returns {PublicKeyCredential}
 */
function credential(response) {
    return {
        id: 'CQgH',
        rawId: bytes(9, 8, 7),
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response,
        getClientExtensionResults: () => ({}),
        toJSON: () => {
            throw new Error('The client serialises the credential itself');
        }
    };
}

/**
 * A new credential as the authenticator returns it; `transports` undefined is a browser that cannot list them
 *
 * @param {string[] | undefined} transports
 * @returns {PublicKeyCredential}
 */
export function newCredential(transports) {
    const response = {
        clientDataJSON: utf8('{"type":"webauthn.create"}'),
        attestationObject: bytes(0xa3, 0x63, 0x66, 0x6d, 0x74)
    };

    if (transports === undefined) {
        return credential(response);
    }
    const listing = { ...response, getTransports: () => transports.slice() };

    return credential(listing);
}

/**
 * An assertion as the authenticator returns it
 *
 * @param {ArrayBuffer | null} userHandle
 * @returns {PublicKeyCredential}
 */
export function assertion(userHandle) {
    const response = {
        clientDataJSON: utf8('{"type":"webauthn.get"}'),
        authenticatorData: bytes(0x49, 0x96, 0x0d, 0x05),
        signature: bytes(0x30, 0x45, 0x02, 0x20),
        userHandle
    };

    return credential(response);
}
