# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added
- `Api\RelyingPartyResolverInterface` (`@api`): the relying party of a store view. Its id is the host of the secure
  base URL; its origins are the origins of the secure base URL and of the secure link URL, each once; its name is
  `webauthn/general/rp_name` (store view scope), else the store's name, else the host.
- The setting "Relying party name" under Stores > Configuration > General > Passkeys (WebAuthn) > Relying Party, for
  every scope, behind the ACL resource `Hryvinskyi_WebAuthn::config`.
- `Api\ChallengeGeneratorInterface` (`@api`): 32 random bytes from a cryptographically secure source.
- `Api\CreationOptionsBuilderInterface` and `Api\RequestOptionsBuilderInterface` (`@api`): the options a browser
  needs to create or use a passkey, ready to encode as JSON, binary fields in base64url. A passkey is discoverable,
  verifies the person and sends no attestation; algorithms ES256, EdDSA, RS256; a timeout of five minutes. With no
  passkey named, the request options leave the allow list out.
- `Api\ResponseParserInterface` (`@api`): reads the JSON the browser client sends into raw bytes, refusing a
  credential type other than `public-key`, an id and raw id of different bytes, a field that is not base64url
  without padding, and a missing field.
- `Api\CeremonyVerifierInterface` (`@api`), implemented over `lbuchs/webauthn`: verifies registrations and assertions
  with the person present and verified, an origin the relying party lists, and a signature counter that grows
  unless both counters are zero.
- `Api\Base64UrlInterface`, `Api\UserEntityFactoryInterface`, `Api\StoredCredentialFactoryInterface` (`@api`), and
  the data contracts under `Api\Data`.
- `Api\Exception\CeremonyFailedException` (`@api`): one message for every reason, the technical reason as its cause.
- `Test\Fixture\SoftwareAuthenticator`: an ES256 passkey device in PHP for consumers' tests.
