# Install preflight delta

## ADDED Requirements

### Requirement: Country selection and evidence identify the measured endpoints
When external reachability diagnostics are enabled, the flow SHALL offer RU, CN, IR and another ISO 3166-1 alpha-2 country code. It SHALL report public FQDN resolution and TCP connectivity to the configured public IP and to the FQDN on served ports from the selected country. It SHALL identify the vantage point when available and SHALL NOT imply country-wide coverage.

#### Scenario: Operator selects a country and reads distinct results
- **WHEN** the operator chooses a preset or enters another valid country code and consents to submission
- **THEN** the report identifies the country, the observed DNS answers, the separately tested address or hostname and served port, and the available probe identity or network context

#### Scenario: Invalid country code or missing coverage
- **WHEN** the operator enters an invalid country code or there is no usable probe in the selected country
- **THEN** an invalid code is corrected before any submission, or the result is marked not measured for that country rather than reachable or blocked
