/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */
// @ts-check

/*
 * The browser's half of a WebAuthn ceremony, for any widget that registers or uses a passkey.
 *
 * The server's options arrive as JSON with every binary value in base64url without padding: the challenge, the
 * user handle, and the id of each excluded or allowed credential. They are parsed into the options the browser
 * takes; an answer of the wrong shape throws a `ContractError` naming the member, so that it never reaches the
 * browser. The browser's credential leaves in the JSON the server reads, its binary values in base64url again.
 *
 * A ceremony never rejects. It resolves with the serialised credential, or with the kind of failure: the browser's
 * refusal is named by a lookup on its error name, a ceremony whose signal was aborted is `aborted` whatever the
 * browser rejects with, a browser without passkeys is `unsupported`, and anything else is `failed`. The consumer
 * chooses the wording for each kind.
 *
 * The module reaches the browser only through the port it is handed, so it holds no wording, touches no page and
 * reads no global.
 */
define([], function () {
    'use strict';

    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

    /** The browser's refusals by error name; any other error is a plain failure */
    const KINDS = Object.freeze({
        NotAllowedError: 'cancelled',
        InvalidStateError: 'already_registered',
        SecurityError: 'insecure',
        AbortError: 'aborted'
    });

    /** @satisfies {Record<PublicKeyCredentialType, true>} */
    const CREDENTIAL_TYPES = Object.freeze({ 'public-key': true });
    /** @satisfies {Record<AuthenticatorTransport, true>} */
    const TRANSPORTS = Object.freeze({ ble: true, hybrid: true, internal: true, nfc: true, usb: true });
    /** @satisfies {Record<AttestationConveyancePreference, true>} */
    const ATTESTATIONS = Object.freeze({ direct: true, enterprise: true, indirect: true, none: true });
    /** @satisfies {Record<AuthenticatorAttachment, true>} */
    const ATTACHMENTS = Object.freeze({ 'cross-platform': true, platform: true });
    /** @satisfies {Record<ResidentKeyRequirement, true>} */
    const RESIDENT_KEYS = Object.freeze({ discouraged: true, preferred: true, required: true });
    /** @satisfies {Record<UserVerificationRequirement, true>} */
    const USER_VERIFICATIONS = Object.freeze({ discouraged: true, preferred: true, required: true });

    /** A value of the wrong shape: `path` names the member, `$` being the whole value */
    class ContractError extends Error {
        /**
         * @param {string} path
         * @param {string} expected
         */
        constructor(path, expected) {
            super(path + ': expected ' + expected);
            this.name = 'ContractError';
            this.path = path;
        }
    }

    /**
     * @param {ArrayBuffer | ArrayBufferView} value
     * @returns {string}
     */
    function toBase64Url(value) {
        const bytes = ArrayBuffer.isView(value)
            ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
            : new Uint8Array(value);
        let text = '';

        for (let start = 0; start < bytes.length; start += 3) {
            const group = ((bytes[start] || 0) << 16) | ((bytes[start + 1] || 0) << 8) | (bytes[start + 2] || 0);
            const letters = Math.min(bytes.length - start, 3) + 1;

            for (let letter = 0; letter < letters; letter++) {
                text += ALPHABET.charAt((group >> (18 - 6 * letter)) & 63);
            }
        }

        return text;
    }

    /**
     * Base64url without padding as bytes. A last group of one letter, a letter outside the alphabet, padding, and
     * bits set beyond the last byte are refused, so that one value has one spelling.
     *
     * @param {string} text
     * @param {string} path
     * @returns {ArrayBuffer}
     */
    function decode(text, path) {
        if (text.length % 4 === 1) {
            throw new ContractError(path, 'base64url without padding');
        }
        const bytes = new Uint8Array(Math.floor(text.length * 3 / 4));
        let pending = 0;
        let bits = 0;
        let written = 0;

        for (let index = 0; index < text.length; index++) {
            const sextet = ALPHABET.indexOf(text.charAt(index));
            if (sextet < 0) {
                throw new ContractError(path, 'base64url without padding');
            }
            pending = ((pending << 6) | sextet) & 0xfff;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                bytes[written++] = (pending >> bits) & 0xff;
            }
        }
        if ((pending & ((1 << bits) - 1)) !== 0) {
            throw new ContractError(path, 'base64url without padding');
        }

        return bytes.buffer;
    }

    /**
     * @param {string} text
     * @returns {ArrayBuffer}
     */
    function fromBase64Url(text) {
        return decode(text, '$');
    }

    /**
     * @param {unknown} value
     * @returns {value is Record<string, unknown>}
     */
    function isRecord(value) {
        return typeof value === 'object' && value !== null && !Array.isArray(value);
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {Record<string, unknown>}
     */
    function record(value, path) {
        if (!isRecord(value)) {
            throw new ContractError(path, 'an object');
        }

        return value;
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {string}
     */
    function text(value, path) {
        if (typeof value !== 'string') {
            throw new ContractError(path, 'a text');
        }

        return value;
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {ArrayBuffer}
     */
    function binary(value, path) {
        return decode(text(value, path), path);
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {number}
     */
    function integer(value, path) {
        if (typeof value !== 'number' || !Number.isInteger(value)) {
            throw new ContractError(path, 'a whole number');
        }

        return value;
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {boolean}
     */
    function flag(value, path) {
        if (typeof value !== 'boolean') {
            throw new ContractError(path, 'true or false');
        }

        return value;
    }

    /**
     * @template T
     * @param {unknown} value
     * @param {string} path
     * @param {(entry: unknown, path: string) => T} parse
     * @returns {T[]}
     */
    function list(value, path, parse) {
        if (!Array.isArray(value)) {
            throw new ContractError(path, 'a list');
        }

        return value.map(function (/** @type {unknown} */ entry, /** @type {number} */ index) {
            return parse(entry, path + '[' + index + ']');
        });
    }

    /**
     * @template {string} T
     * @param {Readonly<Record<T, true>>} set
     * @param {unknown} value
     * @returns {value is T}
     */
    function isMember(set, value) {
        return typeof value === 'string' && Object.prototype.hasOwnProperty.call(set, value);
    }

    /**
     * A parser of one member of a closed set
     *
     * @template {string} T
     * @param {Readonly<Record<T, true>>} set
     * @returns {(value: unknown, path: string) => T}
     */
    function oneOf(set) {
        return function (value, path) {
            if (!isMember(set, value)) {
                throw new ContractError(path, 'one of ' + Object.keys(set).join(', '));
            }

            return value;
        };
    }

    /**
     * A member the server may leave out: undefined when it did, parsed when it did not
     *
     * @template T
     * @param {Record<string, unknown>} json
     * @param {string} key
     * @param {string} path Path of `json`
     * @param {(value: unknown, path: string) => T} parse
     * @returns {T | undefined}
     */
    function optional(json, key, path, parse) {
        return json[key] === undefined ? undefined : parse(json[key], path + '.' + key);
    }

    const credentialType = oneOf(CREDENTIAL_TYPES);
    const transport = oneOf(TRANSPORTS);
    const userVerification = oneOf(USER_VERIFICATIONS);

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {PublicKeyCredentialDescriptor}
     */
    function descriptor(value, path) {
        const json = record(value, path);
        /** @type {PublicKeyCredentialDescriptor} */
        const parsed = { type: credentialType(json.type, path + '.type'), id: binary(json.id, path + '.id') };
        const transports = optional(json, 'transports', path, function (entries, at) {
            return list(entries, at, transport);
        });
        if (transports !== undefined) {
            parsed.transports = transports;
        }

        return parsed;
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {PublicKeyCredentialDescriptor[]}
     */
    function descriptors(value, path) {
        return list(value, path, descriptor);
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {PublicKeyCredentialParameters}
     */
    function parameter(value, path) {
        const json = record(value, path);

        return { type: credentialType(json.type, path + '.type'), alg: integer(json.alg, path + '.alg') };
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {PublicKeyCredentialRpEntity}
     */
    function relyingParty(value, path) {
        const json = record(value, path);
        /** @type {PublicKeyCredentialRpEntity} */
        const parsed = { name: text(json.name, path + '.name') };
        const id = optional(json, 'id', path, text);
        if (id !== undefined) {
            parsed.id = id;
        }

        return parsed;
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {PublicKeyCredentialUserEntity}
     */
    function userEntity(value, path) {
        const json = record(value, path);

        return {
            id: binary(json.id, path + '.id'),
            name: text(json.name, path + '.name'),
            displayName: text(json.displayName, path + '.displayName')
        };
    }

    /**
     * @param {unknown} value
     * @param {string} path
     * @returns {AuthenticatorSelectionCriteria}
     */
    function selection(value, path) {
        const json = record(value, path);
        /** @type {AuthenticatorSelectionCriteria} */
        const parsed = {};
        const attachment = optional(json, 'authenticatorAttachment', path, oneOf(ATTACHMENTS));
        const residentKey = optional(json, 'residentKey', path, oneOf(RESIDENT_KEYS));
        const requireResidentKey = optional(json, 'requireResidentKey', path, flag);
        const verification = optional(json, 'userVerification', path, userVerification);
        if (attachment !== undefined) {
            parsed.authenticatorAttachment = attachment;
        }
        if (residentKey !== undefined) {
            parsed.residentKey = residentKey;
        }
        if (requireResidentKey !== undefined) {
            parsed.requireResidentKey = requireResidentKey;
        }
        if (verification !== undefined) {
            parsed.userVerification = verification;
        }

        return parsed;
    }

    /**
     * @param {unknown} json
     * @returns {PublicKeyCredentialCreationOptions}
     */
    function toCreationOptions(json) {
        const options = record(json, '$');
        /** @type {PublicKeyCredentialCreationOptions} */
        const parsed = {
            rp: relyingParty(options.rp, '$.rp'),
            user: userEntity(options.user, '$.user'),
            challenge: binary(options.challenge, '$.challenge'),
            pubKeyCredParams: list(options.pubKeyCredParams, '$.pubKeyCredParams', parameter)
        };
        const timeout = optional(options, 'timeout', '$', integer);
        const attestation = optional(options, 'attestation', '$', oneOf(ATTESTATIONS));
        const authenticatorSelection = optional(options, 'authenticatorSelection', '$', selection);
        const excludeCredentials = optional(options, 'excludeCredentials', '$', descriptors);
        if (timeout !== undefined) {
            parsed.timeout = timeout;
        }
        if (attestation !== undefined) {
            parsed.attestation = attestation;
        }
        if (authenticatorSelection !== undefined) {
            parsed.authenticatorSelection = authenticatorSelection;
        }
        if (excludeCredentials !== undefined) {
            parsed.excludeCredentials = excludeCredentials;
        }

        return parsed;
    }

    /**
     * Without `allowCredentials` the browser offers every passkey it holds for the relying party
     *
     * @param {unknown} json
     * @returns {PublicKeyCredentialRequestOptions}
     */
    function toRequestOptions(json) {
        const options = record(json, '$');
        /** @type {PublicKeyCredentialRequestOptions} */
        const parsed = { challenge: binary(options.challenge, '$.challenge') };
        const rpId = optional(options, 'rpId', '$', text);
        const timeout = optional(options, 'timeout', '$', integer);
        const verification = optional(options, 'userVerification', '$', userVerification);
        const allowCredentials = optional(options, 'allowCredentials', '$', descriptors);
        if (rpId !== undefined) {
            parsed.rpId = rpId;
        }
        if (timeout !== undefined) {
            parsed.timeout = timeout;
        }
        if (verification !== undefined) {
            parsed.userVerification = verification;
        }
        if (allowCredentials !== undefined) {
            parsed.allowCredentials = allowCredentials;
        }

        return parsed;
    }

    /**
     * @param {AuthenticatorResponse} response
     * @returns {response is AuthenticatorAttestationResponse}
     */
    function isAttestationResponse(response) {
        return 'attestationObject' in response && response.attestationObject instanceof ArrayBuffer;
    }

    /**
     * @param {AuthenticatorResponse} response
     * @returns {response is AuthenticatorAssertionResponse}
     */
    function isAssertionResponse(response) {
        return 'authenticatorData' in response && response.authenticatorData instanceof ArrayBuffer
            && 'signature' in response && response.signature instanceof ArrayBuffer;
    }

    /**
     * @param {PublicKeyCredential} credential
     * @returns {import('Hryvinskyi_WebAuthn/js/webauthn-client').RegistrationJson}
     */
    function serializeRegistration(credential) {
        const response = credential.response;
        if (!isAttestationResponse(response)) {
            throw new ContractError('$.response.attestationObject', 'bytes');
        }

        return {
            id: credential.id,
            rawId: toBase64Url(credential.rawId),
            type: credential.type,
            response: {
                clientDataJSON: toBase64Url(response.clientDataJSON),
                attestationObject: toBase64Url(response.attestationObject),
                transports: typeof response.getTransports === 'function' ? response.getTransports().slice() : []
            }
        };
    }

    /**
     * @param {PublicKeyCredential} credential
     * @returns {import('Hryvinskyi_WebAuthn/js/webauthn-client').AssertionJson}
     */
    function serializeAssertion(credential) {
        const response = credential.response;
        if (!isAssertionResponse(response)) {
            throw new ContractError('$.response.signature', 'bytes');
        }

        return {
            id: credential.id,
            rawId: toBase64Url(credential.rawId),
            type: credential.type,
            response: {
                clientDataJSON: toBase64Url(response.clientDataJSON),
                authenticatorData: toBase64Url(response.authenticatorData),
                signature: toBase64Url(response.signature),
                userHandle: response.userHandle ? toBase64Url(response.userHandle) : null
            }
        };
    }

    /**
     * @param {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort | null | undefined} port
     * @returns {port is import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort
     *     & { readonly credentials: Pick<CredentialsContainer, 'create' | 'get'> }}
     */
    function isSupported(port) {
        return port !== null && port !== undefined
            && Boolean(port.PublicKeyCredential)
            && port.credentials !== undefined
            && typeof port.credentials.create === 'function'
            && typeof port.credentials.get === 'function';
    }

    /**
     * @param {Credential | null} credential
     * @returns {credential is PublicKeyCredential}
     */
    function isPublicKeyCredential(credential) {
        return credential !== null
            && 'rawId' in credential && credential.rawId instanceof ArrayBuffer
            && 'response' in credential && isRecord(credential.response);
    }

    /**
     * @param {string} name
     * @returns {name is keyof typeof KINDS}
     */
    function isRefusal(name) {
        return Object.prototype.hasOwnProperty.call(KINDS, name);
    }

    /**
     * @param {unknown} error
     * @param {AbortSignal | undefined} signal
     * @returns {import('Hryvinskyi_WebAuthn/js/webauthn-client').FailureKind}
     */
    function kindOf(error, signal) {
        if (signal !== undefined && signal.aborted) {
            return 'aborted';
        }
        const name = typeof error === 'object' && error !== null && 'name' in error ? error.name : undefined;

        return typeof name === 'string' && isRefusal(name) ? KINDS[name] : 'failed';
    }

    /**
     * @param {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort | null | undefined} port
     * @param {unknown} optionsJson
     * @param {AbortSignal | undefined} [signal]
     * @returns {Promise<import('Hryvinskyi_WebAuthn/js/webauthn-client').CeremonyResult<
     *     import('Hryvinskyi_WebAuthn/js/webauthn-client').RegistrationJson>>}
     */
    async function create(port, optionsJson, signal) {
        if (!isSupported(port)) {
            return { ok: false, kind: 'unsupported' };
        }
        try {
            /** @type {CredentialCreationOptions} */
            const request = { publicKey: toCreationOptions(optionsJson) };
            if (signal !== undefined) {
                request.signal = signal;
            }
            const credential = await port.credentials.create(request);
            if (!isPublicKeyCredential(credential)) {
                return { ok: false, kind: 'failed' };
            }

            return { ok: true, value: serializeRegistration(credential) };
        } catch (error) {
            return { ok: false, kind: kindOf(error, signal) };
        }
    }

    /**
     * @param {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort | null | undefined} port
     * @param {unknown} optionsJson
     * @param {AbortSignal | undefined} signal
     * @param {import('Hryvinskyi_WebAuthn/js/webauthn-client').Mediation} mediation
     * @returns {Promise<import('Hryvinskyi_WebAuthn/js/webauthn-client').CeremonyResult<
     *     import('Hryvinskyi_WebAuthn/js/webauthn-client').AssertionJson>>}
     */
    async function get(port, optionsJson, signal, mediation) {
        if (!isSupported(port)) {
            return { ok: false, kind: 'unsupported' };
        }
        try {
            /** @type {CredentialRequestOptions} */
            const request = { publicKey: toRequestOptions(optionsJson), mediation: mediation };
            if (signal !== undefined) {
                request.signal = signal;
            }
            const credential = await port.credentials.get(request);
            if (!isPublicKeyCredential(credential)) {
                return { ok: false, kind: 'failed' };
            }

            return { ok: true, value: serializeAssertion(credential) };
        } catch (error) {
            return { ok: false, kind: kindOf(error, signal) };
        }
    }

    /**
     * A browser that cannot answer the question offers no autofill: the answer is a no, never a rejection
     *
     * @param {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnPort | null | undefined} port
     * @returns {Promise<boolean>}
     */
    async function isConditionalMediationAvailable(port) {
        if (!isSupported(port)) {
            return false;
        }
        const publicKeyCredential = port.PublicKeyCredential;
        if (!publicKeyCredential || typeof publicKeyCredential.isConditionalMediationAvailable !== 'function') {
            return false;
        }
        try {
            return (await publicKeyCredential.isConditionalMediationAvailable()) === true;
        } catch (error) {
            return false;
        }
    }

    /** @type {import('Hryvinskyi_WebAuthn/js/webauthn-client').WebAuthnClient} */
    const client = Object.freeze({
        toBase64Url: toBase64Url,
        fromBase64Url: fromBase64Url,
        toCreationOptions: toCreationOptions,
        toRequestOptions: toRequestOptions,
        serializeRegistration: serializeRegistration,
        serializeAssertion: serializeAssertion,
        create: create,
        get: get,
        isSupported: isSupported,
        isConditionalMediationAvailable: isConditionalMediationAvailable,
        ContractError: ContractError
    });

    return client;
});
