# Tasks

## 1. Operator guidance

- [ ] 1.1 Add and cross-link the reachability guidance and legal notice in both READMEs. Verify README tests, bilingual parity, links and the unchanged LICENSE.
- [ ] 1.2 Update the shared Worker SSH prompt in both languages. Extend existing bootstrap tests to verify the trusted-source instructions, cancellation/mismatch before remote authentication, and unchanged noninteractive behavior. Run the targeted bootstrap and wizard tests, Bash syntax checks and ShellCheck.

## 2. Native Panel prefix

- [ ] 2.1 Provision and persist a random `PANEL_BASE_PATH` for fresh installations only. Before activating a selected Panel artifact, verify that it honors the configured mount; test first install, repeat install, legacy configuration and an unsupported candidate without exposing an unprefixed dashboard.
- [ ] 2.2 Publish `PANEL_LOGIN_URL` via both protected credential writers while keeping `PANEL_URL` as the origin. Document retrieval and the unchanged API exposure in both READMEs; test file permissions, correct URL derivation, legacy reads and unchanged API requests.
- [ ] 2.3 Preserve the prefix and its derived login URL across managed update, channel switch, rollback, backup/restore and domain change. Exercise these lifecycle paths with focused regressions, including an unsupported upgrade candidate and a failed domain change.
- [ ] 2.4 Verify via public NGINX using the released GoWave artifact: browser login, assets, reload and logout; old `/auth/login` returns `404` without redirect; a real subscription client can still fetch its original URL, and automation can still use the authenticated API.

## 3. Opt-in country diagnostics

- [ ] 3.1 Qualify an external provider for country-constrained DNS and TCP checks against controlled endpoints, documenting actual probe coverage, disclosure and retention, and how absent probes differ from provider failure. Do not enable a provider that cannot honor the selected country or served-port scope.
- [ ] 3.2 Add a separate opt-in diagnostic phase with RU/CN/IR presets and arbitrary valid ISO country codes; add tests for country validation, consent before any request, disabled provider and decline sending nothing, and DNS plus separate IP/FQDN TCP checks restricted to served ports.
- [ ] 3.3 Present observed probe context and distinguish failure, insufficient coverage and unavailable provider without a deployment gate. Document the feature and its limits in both READMEs and verify the outcome handling with provider fixtures and a consented run against a controlled endpoint.
