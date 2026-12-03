<?php
/**
 * Copyright (c) 2026. Volodymyr Hryvinskyi. All rights reserved.
 * Author: Volodymyr Hryvinskyi <volodymyr@hryvinskyi.com>
 * GitHub: https://github.com/hryvinskyi
 */

declare(strict_types=1);

namespace Hryvinskyi\WebAuthn\Test\Fixture;

/**
 * A passkey device in PHP for tests: an ES256 (P-256) key that answers creation and request options with exactly
 * the JSON the browser client sends to the server
 *
 * A creation answers with attestation `none` (authenticator data flagged user present, user verified and attested
 * credential data, an all-zero AAGUID and the public key as a COSE key); a request answers with authenticator data
 * and a DER ECDSA signature over `authenticatorData || sha256(clientDataJSON)`. The origin, the signature counter,
 * the user-verified flag, the user handle and the relying party it signs for can be set; the counter is reported as
 * set and never moves by itself. Two authenticators built with the same credential id hold different keys.
 */
class SoftwareAuthenticator
{
    private const FLAG_USER_PRESENT = 0x01;
    private const FLAG_USER_VERIFIED = 0x04;
    private const FLAG_ATTESTED_CREDENTIAL_DATA = 0x40;
    private const COSE_KEY_TYPE_EC2 = 2;
    private const COSE_ALGORITHM_ES256 = -7;
    private const COSE_CURVE_P256 = 1;

    /**
     * @var \OpenSSLAsymmetricKey
     */
    private \OpenSSLAsymmetricKey $key;

    /**
     * @var string
     */
    private string $credentialId;

    /**
     * @var int
     */
    private int $counter = 0;

    /**
     * @var bool
     */
    private bool $userVerified = true;

    /**
     * @var string|null
     */
    private ?string $userHandle = null;

    /**
     * @var string|null
     */
    private ?string $signedRpId = null;

    /**
     * @var list<string>
     */
    private array $transports = ['internal'];

    /**
     * @param string $origin the origin the browser reports, such as https://shop.example.com
     * @param string|null $credentialId raw bytes; 16 random bytes when null
     */
    public function __construct(private string $origin, ?string $credentialId = null)
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false) {
            throw new \RuntimeException('OpenSSL could not create a P-256 key.');
        }
        $this->key = $key;
        $this->credentialId = $credentialId ?? random_bytes(16);
    }

    /**
     * Set the origin the browser reports
     *
     * @param string $origin
     * @return $this
     */
    public function setOrigin(string $origin): self
    {
        $this->origin = $origin;

        return $this;
    }

    /**
     * Set the signature counter the next answers report
     *
     * @param int $counter
     * @return $this
     */
    public function setCounter(int $counter): self
    {
        $this->counter = $counter;

        return $this;
    }

    /**
     * Set whether the device says it verified the person
     *
     * @param bool $userVerified
     * @return $this
     */
    public function setUserVerified(bool $userVerified): self
    {
        $this->userVerified = $userVerified;

        return $this;
    }

    /**
     * Set the user handle an assertion carries (raw bytes; null sends none)
     *
     * A creation keeps the handle of its options when none was set.
     *
     * @param string|null $userHandle
     * @return $this
     */
    public function setUserHandle(?string $userHandle): self
    {
        $this->userHandle = $userHandle;

        return $this;
    }

    /**
     * Sign for another relying party than the options name (null signs for the one they name)
     *
     * @param string|null $rpId
     * @return $this
     */
    public function signForRpId(?string $rpId): self
    {
        $this->signedRpId = $rpId;

        return $this;
    }

    /**
     * The credential id, raw bytes
     *
     * @return string
     */
    public function getCredentialId(): string
    {
        return $this->credentialId;
    }

    /**
     * The public key in PEM
     *
     * @return string
     */
    public function getPublicKeyPem(): string
    {
        $details = openssl_pkey_get_details($this->key);
        if ($details === false || !is_string($details['key'] ?? null)) {
            throw new \RuntimeException('OpenSSL could not export the public key.');
        }

        return $details['key'];
    }

    /**
     * Answer creation options as the browser client serialises a new credential
     *
     * @param array<mixed> $options
     * @return array{id: string, rawId: string, type: string, response: array{clientDataJSON: string,
     *     attestationObject: string, transports: list<string>}}
     */
    public function create(array $options): array
    {
        $rp = $options['rp'] ?? null;
        $user = $options['user'] ?? null;
        if (!is_array($rp) || !is_array($user)) {
            throw new \InvalidArgumentException('Creation options name no relying party or no user.');
        }
        if ($this->userHandle === null) {
            $this->userHandle = $this->decode($this->text($user, 'id'));
        }
        $clientDataJson = $this->clientDataJson('webauthn.create', $this->text($options, 'challenge'));
        $authenticatorData = $this->authenticatorData(
            $this->signedRpId ?? $this->text($rp, 'id'),
            self::FLAG_ATTESTED_CREDENTIAL_DATA
        ) . str_repeat("\0", 16)
            . pack('n', strlen($this->credentialId))
            . $this->credentialId
            . $this->coseKey();
        $attestationObject = $this->cborMap([
            [$this->cborText('fmt'), $this->cborText('none')],
            [$this->cborText('attStmt'), $this->cborMap([])],
            [$this->cborText('authData'), $this->cborBytes($authenticatorData)],
        ]);

        return [
            'id' => $this->encode($this->credentialId),
            'rawId' => $this->encode($this->credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $this->encode($clientDataJson),
                'attestationObject' => $this->encode($attestationObject),
                'transports' => $this->transports,
            ],
        ];
    }

    /**
     * Answer request options as the browser client serialises an assertion
     *
     * @param array<mixed> $options
     * @return array{id: string, rawId: string, type: string, response: array{clientDataJSON: string,
     *     authenticatorData: string, signature: string, userHandle: string|null}}
     */
    public function get(array $options): array
    {
        $clientDataJson = $this->clientDataJson('webauthn.get', $this->text($options, 'challenge'));
        $authenticatorData = $this->authenticatorData($this->signedRpId ?? $this->text($options, 'rpId'), 0);
        $signature = '';
        if (!openssl_sign(
            $authenticatorData . hash('sha256', $clientDataJson, true),
            $signature,
            $this->key,
            OPENSSL_ALGO_SHA256
        ) || !is_string($signature)) {
            throw new \RuntimeException('OpenSSL could not sign the assertion.');
        }

        return [
            'id' => $this->encode($this->credentialId),
            'rawId' => $this->encode($this->credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $this->encode($clientDataJson),
                'authenticatorData' => $this->encode($authenticatorData),
                'signature' => $this->encode($signature),
                'userHandle' => $this->userHandle === null ? null : $this->encode($this->userHandle),
            ],
        ];
    }

    /**
     * Build the client data JSON of a ceremony
     *
     * @param string $type
     * @param string $challenge base64url, as the options carry it
     * @return string
     */
    private function clientDataJson(string $type, string $challenge): string
    {
        return json_encode(
            ['type' => $type, 'challenge' => $challenge, 'origin' => $this->origin, 'crossOrigin' => false],
            JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
        );
    }

    /**
     * Build the fixed head of authenticator data: relying party hash, flags and counter
     *
     * @param string $rpId
     * @param int $extraFlags
     * @return string
     */
    private function authenticatorData(string $rpId, int $extraFlags): string
    {
        $flags = self::FLAG_USER_PRESENT | $extraFlags | ($this->userVerified ? self::FLAG_USER_VERIFIED : 0);

        return hash('sha256', $rpId, true) . chr($flags) . pack('N', $this->counter);
    }

    /**
     * Encode the public key as a COSE EC2 key
     *
     * @return string
     */
    private function coseKey(): string
    {
        $details = openssl_pkey_get_details($this->key);
        $ec = is_array($details) ? ($details['ec'] ?? null) : null;
        if (!is_array($ec) || !is_string($ec['x'] ?? null) || !is_string($ec['y'] ?? null)) {
            throw new \RuntimeException('OpenSSL could not export the curve point.');
        }

        return $this->cborMap([
            [$this->cborInt(1), $this->cborInt(self::COSE_KEY_TYPE_EC2)],
            [$this->cborInt(3), $this->cborInt(self::COSE_ALGORITHM_ES256)],
            [$this->cborInt(-1), $this->cborInt(self::COSE_CURVE_P256)],
            [$this->cborInt(-2), $this->cborBytes(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT))],
            [$this->cborInt(-3), $this->cborBytes(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT))],
        ]);
    }

    /**
     * Encode a CBOR integer
     *
     * @param int $value
     * @return string
     */
    private function cborInt(int $value): string
    {
        return $value >= 0 ? $this->cborHead(0, $value) : $this->cborHead(1, -1 - $value);
    }

    /**
     * Encode a CBOR byte string
     *
     * @param string $bytes
     * @return string
     */
    private function cborBytes(string $bytes): string
    {
        return $this->cborHead(2, strlen($bytes)) . $bytes;
    }

    /**
     * Encode a CBOR text string
     *
     * @param string $text
     * @return string
     */
    private function cborText(string $text): string
    {
        return $this->cborHead(3, strlen($text)) . $text;
    }

    /**
     * Encode a CBOR map from pairs of encoded keys and values
     *
     * @param list<array{0: string, 1: string}> $pairs
     * @return string
     */
    private function cborMap(array $pairs): string
    {
        $encoded = $this->cborHead(5, count($pairs));
        foreach ($pairs as [$key, $value]) {
            $encoded .= $key . $value;
        }

        return $encoded;
    }

    /**
     * Encode the head of a CBOR item: its major type and its argument
     *
     * @param int $majorType
     * @param int $argument
     * @return string
     */
    private function cborHead(int $majorType, int $argument): string
    {
        $type = $majorType << 5;
        if ($argument < 24) {
            return chr($type | $argument);
        }
        if ($argument < 0x100) {
            return chr($type | 24) . chr($argument);
        }
        if ($argument < 0x10000) {
            return chr($type | 25) . pack('n', $argument);
        }

        return chr($type | 26) . pack('N', $argument);
    }

    /**
     * Read a text field of decoded options
     *
     * @param array<mixed> $values
     * @param string $key
     * @return string
     */
    private function text(array $values, string $key): string
    {
        $value = $values[$key] ?? null;
        if (!is_string($value)) {
            throw new \InvalidArgumentException(sprintf('The options carry no text "%s".', $key));
        }

        return $value;
    }

    /**
     * Encode bytes in base64url without padding
     *
     * @param string $bytes
     * @return string
     */
    private function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Decode base64url without padding
     *
     * @param string $text
     * @return string
     */
    private function decode(string $text): string
    {
        $bytes = base64_decode(strtr($text, '-_', '+/'), true);
        if ($bytes === false) {
            throw new \InvalidArgumentException('The options carry a value that is not base64url.');
        }

        return $bytes;
    }
}
