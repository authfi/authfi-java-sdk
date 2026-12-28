# Changelog

All notable changes to this library (`io.authfi:authfi-sdk`). It follows [Semantic Versioning](https://semver.org):
before 1.0 a minor version may break, but only with an entry here.

## Unreleased

### Changed

- An agent whose token request fails waits before it asks again: 5 s, doubling with jitter, to 5 minutes after a
  refusal and 30 s when the platform could not answer. A longer `Retry-After` is followed, up to 5 minutes.
  Until then the failure is thrown again, saying when the next request is allowed, and no request is sent. Every
  `AuthFI` the process makes for the same agent and credential shares the wait. When the platform could not answer, a
  token that is still valid is returned instead of the failure.

## 0.4.1

The first release on Maven Central since 0.3.1. Upgrading from 0.3.x: see [UPGRADING.md](UPGRADING.md).

### Changed

- **Spring resource server: `authfi.audience` is required.** The SDK provides the `JwtDecoder`: only access tokens
  whose `aud` names your API are accepted, and `permissions` and `roles` become authorities. **Breaking** for an
  application that set only `issuer-uri` or `jwk-set-uri`: startup fails until the audience is set.
- The Spring Boot auto-configuration binds the `authfi.*` properties, so an application that sets them starts.
- `authfi.tenant` no longer needs a credential when the application only verifies tokens.
- `AuthFI.token(scopes...)` keeps one token per set of scopes and returns the one for the scopes asked for.

### Added

- The verifier accepts access tokens signed with pure ML-DSA-44 (`ML-DSA-44`) and with the composite ML-DSA-44 plus
  Ed25519 (`ML-DSA-44-Ed25519`). Their keys come from the tenant's separate PQ JWKS
  (`/.well-known/jwks-pq.json`), never from the classical one. The composite verifies only when both signatures
  verify, never falls back to a classical key, and a PQ JWKS that cannot be fetched refuses the token.
  The app pins the algorithm: by default only the classical four are accepted, and `TokenVerifier.Builder.algorithms(...)` pins the verifier to exactly the names given. New dependency:
  `org.bouncycastle:bcprov-jdk18on` 1.87.

- `TokenVerifier.Builder.acceptMlDsa87AgentTokens(true)` (default off) lets the verifier accept agent access tokens
  signed with ML-DSA-87. Off, behaviour is unchanged: the algorithm is on no allow-list and its keys are not read from
  the PQ JWKS. On, the key must come from the PQ JWKS with `alg` `ML-DSA-87` and the token header must match it.

## 0.4.0

### Changed

- **Token verification is strict, and `AuthFI.auth()` is replaced by `AuthFI.verifier(audience...)`.** The verifier
  accepts EdDSA, ES256, PS256 and RS256 tokens. It accepts only `typ` `at+jwt` (ID tokens are refused) and checks
  `iss`, `aud`, `exp`, `nbf`, `sub` and `tenant_id`. An audience is required and is never AuthFI's own. Tokens
  with `cnf` or a nested `act` are refused. **Breaking** for code that called `AuthFI.auth()`.
- Agents ask for their token at the token endpoint the authorization server advertises in its discovery document,
  and approvals are signed with the agent key at the advertised endpoints. The discovery path name is corrected.

### Fixed

- `AuthFIConfig`, `AuthFIProperties` and `AgentCredentials` print identifiers only, and `AuthFIException` and
  transport errors mask JWTs, PEM keys, AuthFI key shapes and the client's own secrets, so none of them reaches a
  log. A test fails if any marker secret appears in an output.

## 0.3.1

### Fixed

- The agent endpoints are read from discovery instead of built by hand. In 0.3.0 the agent token URL was
  assembled from the tenant and a version and returned 404, so every agent failed on its first call.

## 0.3.0

The first version on Maven Central.

### Changed

- The group id is `io.authfi`.
- Agents authenticate by signing a `private_key_jwt` assertion with their key, instead of sending a secret.
