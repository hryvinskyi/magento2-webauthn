/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

/*
 * The published type surface of the browser's WebAuthn client, under the module id a page's RequireJS loads it by.
 * A consumer's own type check includes this file and imports the types from that id.
 *
 * The client runs one ceremony at a time: it turns the server's JSON options into the options the browser takes,
 * asks the browser through the port it is handed, and turns the browser's credential into the JSON the server
 * reads. Binary values travel as base64url without padding both ways. A ceremony never rejects: it resolves with
 * the serialised credential or with the kind of failure, and the consumer chooses the wording for each kind.
 */
declare module 'Hryvinskyi_WebAuthn/js/webauthn-client' {
    /**
     * What the client needs of the browser. A page builds it from `window.navigator.credentials` and
     * `window.PublicKeyCredential` at its own composition root; either is absent on a browser without passkeys or on
     * a page that is not a secure context.
     */
    export interface WebAuthnPort {
        readonly credentials?: Pick<CredentialsContainer, 'create' | 'get'> | undefined;
        readonly PublicKeyCredential?: {
            readonly isConditionalMediationAvailable?: (() => Promise<boolean>) | undefined;
        } | undefined;
    }

    /**
     * Why a ceremony did not end with a credential:
     * - `cancelled`: the person dismissed the browser's prompt, or it timed out (the browser does not tell the two
     *   apart);
     * - `already_registered`: the authenticator already holds one of the credentials the server excluded;
     * - `insecure`: the page's origin may not use the relying party it was given;
     * - `aborted`: the caller's signal ended the ceremony;
     * - `unsupported`: the browser has no passkeys, or the page is not a secure context;
     * - `failed`: anything else, a server answer of the wrong shape included.
     */
    export type FailureKind = 'cancelled' | 'already_registered' | 'insecure' | 'aborted' | 'unsupported' | 'failed';

    /** How a sign-in asks: with the browser's prompt, or through the autofill list of a username field */
    export type Mediation = 'optional' | 'conditional';

    /** A new credential as the server reads it */
    export interface RegistrationJson {
        readonly id: string;
        readonly rawId: string;
        readonly type: string;
        readonly response: {
            readonly clientDataJSON: string;
            readonly attestationObject: string;
            /** Empty when the browser cannot say how the authenticator is reached */
            readonly transports: readonly string[];
        };
    }

    /** A signed assertion as the server reads it */
    export interface AssertionJson {
        readonly id: string;
        readonly rawId: string;
        readonly type: string;
        readonly response: {
            readonly clientDataJSON: string;
            readonly authenticatorData: string;
            readonly signature: string;
            /** `null` when the authenticator returned no user handle */
            readonly userHandle: string | null;
        };
    }

    /** What a ceremony resolves with */
    export type CeremonyResult<T> =
        | { readonly ok: true; readonly value: T }
        | { readonly ok: false; readonly kind: FailureKind };

    /** A value of the wrong shape: `path` names the member, `$` being the whole value */
    export interface ContractError extends Error {
        readonly path: string;
    }

    export interface ContractErrorConstructor {
        new (path: string, expected: string): ContractError;
        readonly prototype: ContractError;
    }

    export interface WebAuthnClient {
        /** Bytes as base64url without padding */
        toBase64Url(bytes: ArrayBuffer | ArrayBufferView): string;

        /** Base64url without padding as bytes; throws a `ContractError` for any other text */
        fromBase64Url(text: string): ArrayBuffer;

        /** The server's creation options for the browser; throws a `ContractError` when their shape is wrong */
        toCreationOptions(json: unknown): PublicKeyCredentialCreationOptions;

        /** The server's request options for the browser; throws a `ContractError` when their shape is wrong */
        toRequestOptions(json: unknown): PublicKeyCredentialRequestOptions;

        serializeRegistration(credential: PublicKeyCredential): RegistrationJson;

        serializeAssertion(credential: PublicKeyCredential): AssertionJson;

        /** Registers a new passkey */
        create(
            port: WebAuthnPort | null | undefined,
            optionsJson: unknown,
            signal?: AbortSignal | undefined
        ): Promise<CeremonyResult<RegistrationJson>>;

        /** Signs in with a passkey */
        get(
            port: WebAuthnPort | null | undefined,
            optionsJson: unknown,
            signal: AbortSignal | undefined,
            mediation: Mediation
        ): Promise<CeremonyResult<AssertionJson>>;

        /** Whether the browser offers passkeys to this page */
        isSupported(port: WebAuthnPort | null | undefined): boolean;

        /** Whether the browser lists passkeys in the autofill of a username field; never rejects */
        isConditionalMediationAvailable(port: WebAuthnPort | null | undefined): Promise<boolean>;

        readonly ContractError: ContractErrorConstructor;
    }
}
