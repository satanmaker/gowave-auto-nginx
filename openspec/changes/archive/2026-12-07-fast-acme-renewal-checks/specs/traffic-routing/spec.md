# Spec Delta

## MODIFIED Requirements

### Requirement: 3-Stage Dual-Lineage Let's Encrypt TLS Bootstrap Sequence
The installer SHALL issue primary, REALITY and optional Vision certificates through a temporary HTTP-01 webroot, activate production Stream/HTTPS, then dry-run renewal of each owned lineage without a randomized delay. The REALITY lineage SHALL include the cover apex and optional www only when explicitly selected and owned by the Master. Without explicit cover, no apex SHALL be inferred or added. Worker certificates SHALL NOT claim Master cover names.

#### Scenario: Bootstrap certificates on fresh host
- **GIVEN** a clean host without pre-existing Let's Encrypt certificates
- **WHEN** the installer initiates TLS provisioning
- **THEN** it deploys temporary port 80 webroot `/var/www/gowave-acme`, binds IPv6 only when host IPv6 is active, starts NGINX, issues primary and REALITY certificates and optional Vision certificate via `certbot certonly --webroot`, adds only explicitly selected and validated Master cover names to the REALITY lineage, deploys production Stream and HTTPS using the selected live paths, verifies `certbot renew --dry-run` with NGINX online and refuses unmanaged host traffic.

#### Scenario: Port 80 serves ACME for every managed name
- **GIVEN** an active production port 80 vhost
- **WHEN** a plain HTTP request arrives for the host's primary, REALITY, enabled Vision or explicitly selected owned cover name
- **THEN** `/.well-known/acme-challenge/` is served from `/var/www/gowave-acme` without redirection, other paths return `301 https://$host$request_uri`, and unmanaged hosts terminate with `444`.

#### Scenario: Prohibition of self-signed fallback certificates and fail-fast validation
- **GIVEN** an installer or domain-change process issuing certificates via Certbot ACME
- **WHEN** certificate issuance fails or produces an error
- **THEN** the affected provisioning operation halts with nonzero status without activating incomplete virtual hosts, no self-signed production fallback is generated, and certificate existence, validity exceeding 24 hours and private-public key consistency must be verified before production activation.

#### Scenario: Automated Certbot renewal deploy hook
- **GIVEN** an active installation with deployed Let's Encrypt certificates
- **WHEN** background ACME renewal succeeds via `certbot.timer`
- **THEN** `/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh` executes `nginx -t -q` and reloads NGINX with `nginx -s reload` only after successful validation, without manual intervention.

#### Scenario: Positional installation without explicit cover
- **GIVEN** a complete positional install invocation with no explicit cover configuration
- **WHEN** TLS bootstrap runs without interactive prompts
- **THEN** only the selected primary, REALITY and optional Vision identities receive certificates and routes; no apex/www is inferred, requested as a SAN or activated as a cover alias, and REALITY fallback still serves cover under its configured identity.

#### Scenario: Worker shares the Master's DNS zone
- **GIVEN** Master owns `example.com` and optional `www.example.com`, and Worker on another IP uses `node-1.example.com`, `reality-node-1.example.com` and optional `xtls-node-1.example.com`
- **WHEN** Worker bootstrap or renewal runs
- **THEN** only the Worker identities are issued or renewed, Master apex/www are absent from Worker SANs and ACME routes, and Master DNS, certificates and routes remain unchanged.

#### Scenario: Installation dry runs only the named owned lineages without delay
- **GIVEN** a Panel or Worker with its production NGINX configuration online and an unrelated Certbot lineage on the same host
- **WHEN** installation verifies certificate renewal
- **THEN** it dry-runs each selected owned lineage by name without a randomized pre-renewal delay, does not select the unrelated lineage, and does not replace active certificates or change the scheduling policy for ordinary renewals.

#### Scenario: Production issuance settings do not select the dry-run endpoint
- **WHEN** an installation that uses Let's Encrypt reaches the renewal dry run, including when its production issuance endpoint was set explicitly
- **THEN** the dry run uses Let's Encrypt staging, never production.
- **AND** an installation in the existing validated local ACME fixture mode uses its pinned fixture instead, with its configured trust checks intact.

#### Scenario: Failed dry run still fails installation
- **WHEN** any selected lineage fails its renewal dry run on either role
- **THEN** installation names the failing lineage, fails the provisioning operation, and follows the existing recovery path instead of reporting success.
