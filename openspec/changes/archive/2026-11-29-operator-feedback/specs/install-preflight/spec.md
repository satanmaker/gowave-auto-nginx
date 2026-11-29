# Install preflight delta

## MODIFIED Requirements

### Requirement: External checks cover DNS and served ports only, from a selected country

The flow SHALL resolve each configured public FQDN and test the configured public IP and the FQDN separately from a country the operator selects among the RU, CN and IR presets or any assigned ISO 3166-1 alpha-2 code. Before installation it SHALL probe reachability with ICMP echo only; once port 443 serves, it SHALL probe HTTPS on 443. It SHALL report the country and probe context, SHALL NOT scan unrelated ports, and SHALL distinguish an unavailable provider from insufficient coverage.

#### Scenario: DNS and served-port checks pass from a selected country

- **GIVEN** a public FQDN resolves and the host answers the ICMP or HTTPS probe used at that stage from an available probe in the selected country
- **WHEN** the operator requests external preflight
- **THEN** the flow reports the DNS result and the reachability results for the public IP and for the FQDN separately, including the country and probe context where available

#### Scenario: Address and hostname results diverge

- **GIVEN** the configured public IP answers the probe from the selected country while the FQDN does not
- **WHEN** the external check completes
- **THEN** the report shows the IP result and the FQDN result separately, does not summarise the deployment as reachable, and keeps the operator's continue-or-return choice

#### Scenario: Unassigned country code is corrected before any request

- **GIVEN** the operator types a two-letter value that is not an assigned country code, such as `UK` or `EU`
- **WHEN** the flow validates the selection
- **THEN** it repeats the question with the existing invalid-code message, makes no third-party request, and accepts the next assigned code or preset

#### Scenario: External check fails and operator chooses to continue

- **GIVEN** an external DNS or reachability check fails
- **WHEN** the result is shown
- **THEN** the flow explains the failed check, does not classify the deployment as blocked, and asks whether to continue or return to editing the deployment plan

#### Scenario: Port 443 is not probed before it is served

- **GIVEN** a fresh deployment whose HTTPS listener does not exist yet because installation has not run
- **WHEN** the external check runs before the first mutation
- **THEN** the flow probes ICMP only and reports no TCP or SSH port result, so a closed port is neither measured nor reported as blocking

#### Scenario: Probe coverage is insufficient

- **GIVEN** the selected country has no available probe or the service returns no usable result
- **WHEN** the external check completes
- **THEN** the flow reports that reachability could not be determined, does not classify the VPS as blocked or reachable, and offers continuing or returning to editing

#### Scenario: External service is unavailable

- **GIVEN** the external probe API cannot be reached or rejects a request
- **WHEN** preflight handles the service error
- **THEN** it reports the diagnostic as unavailable, distinct from insufficient coverage, and lets the operator continue or return without treating the service failure as a deployment failure
