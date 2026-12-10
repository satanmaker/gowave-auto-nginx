# Spec Delta

## RENAMED Requirements
- FROM: `### Requirement: Worker fingerprint prompt explains independent verification`
- TO: `### Requirement: Remote node fingerprint prompt explains independent verification`
- FROM: `### Requirement: New installations review a required cover apex and a DNS-verified www alias`
- TO: `### Requirement: New installations review a required cover domain and a DNS-verified www alias`
- FROM: `### Requirement: Operator-facing XTLS terminology is consistent`
- TO: `### Requirement: Operator-facing Vision terminology is consistent`
- FROM: `### Requirement: Keeping XTLS and disabling XTLS are different actions`
- TO: `### Requirement: Keeping Vision and disabling Vision are different actions`

## MODIFIED Requirements

### Requirement: Questions reflect the role and preserve prior answers
The wizard SHALL identify the current server role, remote node ordinal and total, distinguish the certificate contact from Panel login and the display name from DNS, and ask traffic-profile questions only for traffic nodes. On invalid input it SHALL explain the constraint and reprompt the offending field before proceeding.

#### Scenario: Conflicting cover domain on the second node
- **WHEN** the operator enters the Remote node's Node domain again as its REALITY domain
- **THEN** the wizard names the conflicting role and repeats only the REALITY domain prompt before asking about Vision; language, Panel, first Remote node and current Remote node answers remain intact.

#### Scenario: Panel-only local server
- **WHEN** the operator chooses a Panel here and nodes elsewhere
- **THEN** the wizard does not ask for local node name, country or local Vision and still offers optional Vision separately for each remote node, including a node added later.

### Requirement: Domain questions explain role and observable routing
The wizard SHALL distinguish the Panel server Cover domain, Panel domain, Node domain, REALITY domain, and optional Vision domain in RU and EN. It SHALL explain each name before collection and never describe the Node domain as a Panel. Hysteria2 SHALL use the node's primary domain without requiring another hostname or Vision.

#### Scenario: Panel domain explanation
- **WHEN** the operator plans `example.com`, `panel.example.com`, `cdn.example.com` and optional `vision.example.com`
- **THEN** the wizard identifies the Cover domain as the Cover site, the Panel domain as UI/API/subscriptions and shared TLS transports, and REALITY/Vision as protocol endpoints whose unauthenticated fallback exposes only Cover site content. With a Local node, it also identifies the Panel domain as the Hysteria2 endpoint over UDP.

#### Scenario: Node domain explanation
- **WHEN** a Remote node with Vision is planned
- **THEN** the wizard asks for three distinct names: the Node domain for XHTTP/WS/gRPC, Cover site and Hysteria2 over UDP, the second for REALITY and the third for Vision. It states that no Panel is installed there.

#### Scenario: Node without Vision
- **WHEN** Vision is disabled for a Remote node
- **THEN** only Node domain and REALITY domain are required; all five default inbounds remain available and no Vision certificate or listener is planned.

### Requirement: Domain and certificate ownership review
Before mutation the plan SHALL show each hostname's target server, role, expected ordinary-client behavior, protocol address versus SNI, and certificate SAN ownership. Cover names SHALL be explicit rather than guessed from DNS suffix labels. A same-zone Remote node SHALL NOT implicitly claim the Panel server's Cover domain or www certificate names.

#### Scenario: Shared zone on distinct hosts
- **WHEN** the Panel server owns `example.com` and a Remote node on another IP uses `node-1.example.com`, `reality-node-1.example.com` and `vision-node-1.example.com`
- **THEN** review assigns the Cover domain and optional www to the Panel server only, shows three Remote node certificate identities without Panel Cover domain SANs and does not ask to move Cover domain DNS to the Remote node.

#### Scenario: Multi-label public suffix
- **WHEN** the Panel server uses `panel.example.co.uk` with explicit Cover domain `example.co.uk`
- **THEN** review retains that Cover domain, never substitutes `co.uk`, and validates each chosen name against its target server.

#### Scenario: Conflicting ownership or certificate validation
- **WHEN** a name conflicts with another role, target or unsuitable certificate lineage
- **THEN** the wizard explains the owner and conflict, returns to the affected field or certificate choice and preserves the remaining plan; no certificate is silently reassigned.

#### Scenario: Existing deployment preview
- **WHEN** existing domains or certificate paths differ from the proposed model
- **THEN** the wizard shows the existing-to-proposed routing and SAN changes and requires explicit migration confirmation before mutation.

### Requirement: Remote node fingerprint prompt explains independent verification
Onboarding SHALL explain in the selected language how to obtain the Ed25519 fingerprint from a trusted source, compare it with the network result, submit the complete trusted value, and cancel when verification is impossible.

#### Scenario: Operator verifies the Node key
- **GIVEN** onboarding reaches the fingerprint question for a Remote node server
- **WHEN** the prompt is shown
- **THEN** it names the server, shows the network fingerprint, and tells the operator to run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` on that Node server through the provider console or an already trusted SSH session
- **AND** it says to compare both values and enter only the complete `SHA256:...` from the trusted source when they match, not the network value copied blindly

#### Scenario: The fingerprint cannot be verified
- **GIVEN** onboarding reaches the fingerprint question and the operator cannot obtain a trusted value
- **WHEN** the operator cancels the prompt or submits a value that does not match
- **THEN** the prompt states how to cancel, and the flow authorises no key and runs no command on that server

### Requirement: New installations review a required cover domain and a DNS-verified www alias
The new-Panel wizard SHALL require a distinct registered Cover domain, and SHALL show the name and destination before deployment. An unambiguous suggestion can be accepted with Enter. The wizard SHALL preselect `www` only when DNS verifies it belongs to the same server and it does not conflict with another role. Review SHALL show the decision and allow exclusion without a separate required prompt.

#### Scenario: An eligible www alias redirects to the apex
- **WHEN** a new Panel plan with the required Cover domain and its verified `www` alias is approved
- **THEN** the Cover domain serves the built-in Cover site, the certificate covers both names, and browser HTTPS requests to `www` redirect to the Cover domain while HTTP-01 challenges remain reachable.

#### Scenario: Missing, conflicting or foreign www does not block the apex
- **WHEN** the Cover domain is valid but `www` is absent, unverified, assigned to another role or resolves to another server
- **THEN** the wizard explains the omission and deploys the Cover domain without claiming `www` in routes or certificates.

#### Scenario: No suggestion requires an explicit apex
- **WHEN** no unambiguous Cover domain can be suggested during initial collection
- **THEN** the wizard requires a nonempty explicit answer and rejects a conflicting name or wrong DNS destination before issuance.

#### Scenario: Review can exclude a verified alias
- **WHEN** the operator excludes a preselected `www` alias before approving the plan
- **THEN** the Cover domain is still deployed and `www` is not claimed in routes or certificates.

#### Scenario: Existing cover ownership is preserved
- **WHEN** the operator resumes a reviewed plan, adds a node, or repeats an existing installation without requesting a cover change
- **THEN** the wizard does not recollect reviewed cover ownership or silently adopt `www`.

### Requirement: Both entry points use the same remote-node card
Initial deployment and add-to-existing-Panel SHALL ask for the same remote-node fields in the same order and use the same labels in collection, review and correction. The card SHALL distinguish Node domain, REALITY domain, optional Vision domain and SSH address. The Panel domain and Cover domain SHALL NOT be described as the REALITY domain.

#### Scenario: An existing Panel supports the same Node XTLS choice
- **WHEN** a remote-node card is entered by either route
- **THEN** the operator sees the same field names and can select Vision in both; Panel-specific choices are not requested when adding only a Remote node.

### Requirement: Wizard inputs reach registration without changing their meaning
The wizard SHALL normalize a Remote node SSH hostname to a validated registration IP before granting temporary access, pin the intended SSH identity, and use that validated IP at registration. Display names SHALL use a shared wizard and registration contract, preserving internal spaces after trimming surrounding whitespace.

#### Scenario: An SSH hostname is not passed as an IP
- **WHEN** the operator enters a resolvable SSH hostname
- **THEN** the wizard displays the selected address before access and supplies the same validated IP to registration; an unavailable or ambiguous address is corrected before issuing a key.

#### Scenario: A display name accepted in the wizard reaches the Panel
- **WHEN** the operator confirms exit country and gives an unused display name such as `NL 2`
- **THEN** the wizard and CLI accept it and the exact display name is read back from the Panel separately from the country code.

### Requirement: Operator-facing Vision terminology is consistent
Operator-facing prompts, review, retry, and documentation SHALL introduce VLESS TLS Vision at first mention and use Vision as the short label, matching `--vision-domain` and `GOWAVE_VISION_DOMAIN` without using `XTLS domain` as a separate label. Existing Xray flow values (`xtls-rprx-vision`) SHALL retain their protocol meaning. <!-- terminology-guard: allow -->

#### Scenario: An existing plan keeps its XTLS selection under the new labels
- **WHEN** a deployment plan with `--vision-domain`-equivalent settings is reviewed or restored
- **THEN** the wizard displays the configured Vision domain under the canonical Vision label without changing its selection or Xray flow.

### Requirement: Keeping Vision and disabling Vision are different actions
In review or preflight correction the wizard SHALL preserve the current Vision selection on an empty answer. Replacing the domain and disabling Vision SHALL be explicit actions on either role.

#### Scenario: Retrying a XTLS name keeps XTLS enabled
- **WHEN** the operator presses Enter at a Vision correction question with a current value
- **THEN** Vision remains enabled with the same domain and certificate count.

#### Scenario: Explicit disabling updates the plan
- **WHEN** the operator explicitly disables Vision on a Panel server or Remote node
- **THEN** the reviewed plan drops that Vision name and updates the certificate count before deployment.
