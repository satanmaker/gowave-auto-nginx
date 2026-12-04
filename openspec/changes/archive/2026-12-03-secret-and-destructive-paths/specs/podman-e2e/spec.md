# Podman E2E delta

## ADDED Requirements

### Requirement: Host payload construction escapes operator-supplied values

A harness component that builds a Host or subscription payload SHALL serialize it with a JSON encoder and SHALL NOT concatenate an address or name into a JSON literal.

#### Scenario: A value with a quote stays a value

- **GIVEN** an address or name containing a quote or a newline
- **WHEN** the hosts block is built
- **THEN** the result is valid JSON, the value is transmitted verbatim, and no extra field or record appears

#### Scenario: Serialized payload round-trips

- **WHEN** the payload is parsed back
- **THEN** it equals the structure that was serialized

### Requirement: Credential scans cover every length and encoding they claim

A credential scan SHALL derive its search forms from the actual secret, covering short values and the encodings an argv can carry, and SHALL NOT skip a form because the value is short. A result of `absent` SHALL mean the value was searched for.

#### Scenario: A short password is still scanned

- **GIVEN** an administrator password shorter than eight characters present in a trace
- **WHEN** the scan runs
- **THEN** it is found and the result is not `absent`

#### Scenario: A short base64 form is still scanned

- **GIVEN** a secret shorter than sixteen bytes encoded as base64 in argv
- **WHEN** the scan runs
- **THEN** the encoded form is searched and found

#### Scenario: A clean trace still reports absent

- **GIVEN** a trace containing none of the secret's forms
- **WHEN** the scan runs
- **THEN** it reports absent and names the forms it searched

### Requirement: Fixtures hold no other-readable private material

A test fixture that writes a private key or credential SHALL create it mode `0600` inside a mode `0700` directory and SHALL remove both in cleanup.

#### Scenario: Fixture key mode is asserted

- **WHEN** a fixture writes a private key
- **THEN** the file mode is `0600`, its directory is `0700`, and the test asserts both

#### Scenario: Fixture cleanup removes the material

- **WHEN** the test finishes, including on failure
- **THEN** the temporary directory and its key are gone
