# Panel–node integration delta

## ADDED Requirements

### Requirement: Verification verdicts fail closed when credentials cannot be built

An mTLS verification SHALL report exactly one of `authenticated`, `mtls_only` or `failed`: `authenticated` only when a signed token and a loaded client identity produced a `200`; `mtls_only` when the mutual-TLS handshake succeeded but the HTTP layer did not authenticate the client; `failed` otherwise. Only `authenticated` SHALL be reported as PASS.

#### Scenario: Signing failure is unverified

- **GIVEN** a private key that cannot sign the JWT or a client certificate that cannot be loaded
- **WHEN** the node mTLS verifier runs
- **THEN** it reports `failed`, names the failure, and exits non-zero

#### Scenario: Unauthorized response is not a pass

- **GIVEN** a verifier that has no signed token because signing failed
- **WHEN** the node answers `401 Unauthorized`
- **THEN** the verdict is `failed` because the token could not be built, the signing failure is named, and the authenticated route is recorded as not proven

#### Scenario: Mutual TLS without authorization is its own verdict

- **GIVEN** a signed token and a loaded client identity
- **WHEN** the node completes the mutual-TLS handshake and rejects the request with `401`
- **THEN** the verifier reports `mtls_only`, which is not PASS and not the same as `failed`

#### Scenario: Authenticated route still passes

- **GIVEN** a signed token and a loaded client identity on a healthy node
- **WHEN** the verifier queries the health endpoint
- **THEN** the node returns 200 and the verifier reports `authenticated` and PASS
