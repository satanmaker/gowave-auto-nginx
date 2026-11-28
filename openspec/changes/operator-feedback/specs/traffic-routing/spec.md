# Traffic routing delta

## ADDED Requirements

### Requirement: New Panels have a persistent dashboard prefix
A new managed Panel on a supported GoWave release SHALL use a randomly generated dashboard prefix. The installer SHALL NOT automatically migrate existing Panels or silently fall back to the standard dashboard path if the selected release cannot support the required prefix.

#### Scenario: Browser opens the prefixed login
- **WHEN** an administrator opens the generated HTTPS login URL through the public NGINX endpoint
- **THEN** the browser can load the login page, sign in, reload a dashboard route, and sign out with assets served under the configured prefix

#### Scenario: Standard dashboard path is not exposed
- **WHEN** a visitor requests `/auth/login` without the configured prefix on a new prefixed installation
- **THEN** the response is `404` with no redirect to the prefixed URL

#### Scenario: Existing installations retain their URL
- **WHEN** an existing Panel without a prefix is updated or reconfigured
- **THEN** its previous dashboard path remains unchanged unless the operator explicitly changes it outside this feature

#### Scenario: Selected release lacks prefix support
- **WHEN** a fresh managed installation would use an unsupported Panel release
- **THEN** installation reports why it cannot provide the required dashboard path before exposing a public dashboard

### Requirement: Dashboard login URL is separate from API and subscription URLs
A prefixed deployment SHALL publish its full HTTPS login URL in the root-only credentials file without changing the Panel API origin, public subscription paths, or authentication policy. Managed lifecycle operations SHALL preserve the prefix and keep the saved login URL consistent with the active domain.

#### Scenario: Clients and automation keep using existing paths
- **WHEN** a client fetches an existing subscription path or automation uses the saved API origin
- **THEN** both use their existing root-based endpoints and the protected API still requires authentication

#### Scenario: Lifecycle preserves the dashboard path
- **WHEN** a prefixed Panel is reapplied, updated, restored from its backup, or moved to a new managed domain
- **THEN** the prefix stays the same and the protected saved URL points to the active hostname and prefix
