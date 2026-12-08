# interactive-deployment Specification

## Purpose

Gives the operator one interactive route to plan and run a GoWave deployment or an add-nodes operation, keeps the plan editable until the first mutation, and reports and retries each remote-node failure without cancelling the rest of the work.

## Requirements

### Requirement: One interactive entrypoint exposes deployment and lifecycle operations

The user-facing script SHALL provide one interactive entrypoint for new Panel, local-node, and remote-node deployments, for adding nodes to an existing Panel, and for the available lifecycle operations, while preserving modular internal implementation and the existing non-interactive command contracts.

#### Scenario: Operator opens the interactive entrypoint

- **GIVEN** the operator launches the script with a terminal and no explicit command
- **WHEN** the interface starts
- **THEN** it presents one menu containing new deployment, add nodes to an existing Panel, and the lifecycle operations, and prints no installation output before that menu

#### Scenario: Existing positional commands remain compatible

- **GIVEN** a complete existing positional invocation
- **WHEN** it is run without an interactive terminal
- **THEN** it performs no menu or language prompt and preserves the existing argument contract

### Requirement: Plan review precedes all deployment mutations

The interactive flow SHALL present a complete deployment plan and allow review and editing of any collected value before the operator confirms the first deployment mutation. After the first mutation it SHALL offer edits only for work that has not yet run and SHALL NOT claim to undo a completed phase.

#### Scenario: Operator confirms a reviewed plan

- **GIVEN** the plan is complete and validated
- **WHEN** the operator confirms deployment
- **THEN** deployment starts using the values shown in the final plan summary

#### Scenario: Operator edits a value before confirmation

- **GIVEN** the plan has been collected but not confirmed
- **WHEN** the operator selects any plan field for editing
- **THEN** only that field and dependent validations are recomputed, the updated plan is shown, and no server has yet been modified

#### Scenario: Going back after deployment started changes nothing already done

- **GIVEN** deployment has started and at least one phase has completed
- **WHEN** the operator asks to go back
- **THEN** no completed phase is re-run, no compensating action is executed, and the flow offers only edits or choices for work that has not yet run

### Requirement: A node failure does not cancel independent deployment work

The deployment flow SHALL treat each planned Panel or remote-node operation as independently reportable, SHALL continue unrelated planned work after an individual remote-node failure, and SHALL finish and report the Panel installation even when a node failed.

#### Scenario: One remote node fails during a multi-node deployment

- **GIVEN** the Panel deployment and several remote nodes are planned
- **WHEN** one remote node fails onboarding
- **THEN** Panel deployment and other independent node operations continue, and the failed node is recorded with its target, phase, and diagnostic reason

#### Scenario: All node attempts finish

- **GIVEN** one or more remote nodes failed
- **WHEN** the batch completes
- **THEN** the final report distinguishes successful and failed nodes and offers a selective retry of failed nodes only

### Requirement: Retry handles partial state explicitly

The retry flow SHALL inspect possible partial Panel and VPS state and require operator confirmation before continuing or compensating any failed node attempt. A retry SHALL NOT re-run sibling nodes that already succeeded.

#### Scenario: Retry finds partial state

- **GIVEN** a prior node attempt may have left state on the Panel or VPS
- **WHEN** the operator starts a retry
- **THEN** the flow reports discovered state on both sides and waits for an explicit choice before any cleanup or continuation

#### Scenario: Retry finds no partial state

- **GIVEN** diagnostics find no state from a previous attempt
- **WHEN** the retry flow presents its findings
- **THEN** it identifies that no relevant partial state was found and asks for confirmation before retrying

#### Scenario: Retry stops when state cannot be established

- **GIVEN** the transaction journal cannot be read or the node cannot be inspected
- **WHEN** the retry flow finishes its diagnosis
- **THEN** it stops that retry, preserves the discovered state unchanged, and presents the manual recovery route instead of retrying or cleaning up

### Requirement: Retry inspection uses the onboarding access contract

When a retry inspects a remote VPS, it SHALL establish access exactly as onboarding does — a host-key fingerprint the operator types in full, whose prompt explains how to verify it from a trusted source, a password read without echo, and a temporary key the host timer removes — and SHALL NOT reuse or cache credentials from the earlier attempt.

#### Scenario: Retry asks for the fingerprint again

- **GIVEN** a retry needs to inspect a remote VPS whose earlier attempt used temporary access
- **WHEN** the inspection starts
- **THEN** the flow presents the host-key fingerprint for that attempt and requires it to be typed in full before any key or password reaches the host

#### Scenario: Retry prompt explains the trusted source

- **GIVEN** a retry presents a Worker host-key fingerprint
- **WHEN** the prompt is shown
- **THEN** it explains obtaining the value through the provider console or an already trusted session, entering the complete trusted value, and cancelling when it cannot be verified

#### Scenario: An interrupted retry leaves no temporary access

- **GIVEN** a retry inspection is interrupted after access was authorised
- **WHEN** the flow exits
- **THEN** the temporary key and its expiry timer are removed from the node and no password remains on the Panel host

### Requirement: Partial node success has its own reported status and exit code
The flow SHALL record every planned node's final state and recompute the final exit after retries. Exit zero SHALL require verified readiness of all planned components and required cleanup/security controls. A ready Panel with any failed or indeterminate node SHALL use a distinct partial-success code, including when no remote node succeeded. Failed-node retry SHALL be offered regardless of successful sibling count.

#### Scenario: Complete success exits zero
- **GIVEN** every planned node has verified registration and required readiness and cleanup checks passed
- **WHEN** the command ends
- **THEN** it exits zero and reports each node's actual verified scope without claiming untested traffic compatibility.

#### Scenario: Partial success is distinguishable from both outcomes
- **GIVEN** the Panel installation succeeded and one of three planned nodes failed
- **WHEN** the command ends
- **THEN** it exits with the partial-success code, distinct from Panel failure, and reports one failed and two registered nodes.

#### Scenario: Only remote node fails
- **GIVEN** Panel and local Node succeeded but the single remote Node failed
- **WHEN** the first batch finishes
- **THEN** a selective retry is offered for that node and declining it returns partial success, not Panel failure.

#### Scenario: Retry repairs all failures
- **WHEN** confirmed retry makes every component ready and required cleanup succeeds
- **THEN** the report and exit are recomputed from final states and the earlier failed attempt does not force a nonzero exit.

### Requirement: Interactive navigation preserves readable screens

The menu SHALL keep status and terminal operation results visible until the operator explicitly returns. Plan review SHALL distinguish start, edit Panel, edit a selected node and cancel before mutation. Return after mutation SHALL NOT imply undo or retry. Positional commands SHALL NOT acquire a pause.

#### Scenario: Status remains readable

- **WHEN** status finishes from the menu, including a degraded health result
- **THEN** findings and a localized return prompt remain visible until input; Enter returns to the menu without asking for language again.

#### Scenario: Edit or abandon a reviewed plan

- **WHEN** the operator edits the second node and then cancels at review
- **THEN** unrelated answers remain, dependent checks rerun and no server has been changed.

### Requirement: Onboarding reports live stages and verified results
Interactive install and add-node SHALL display node identity and current stage before SSH, input, installation, verification and cleanup waits, including after country entry. Each wait SHALL have a documented finite budget and safe progress output. Final reports SHALL separate Panel and node outcomes, failed stage, reason and next action, remain readable until return and never expose raw credential-bearing output.

#### Scenario: Mixed batch result
- **WHEN** one of two workers fails after Panel installation
- **THEN** the wizard shows Panel installed, one of two registered, node names and failure reason; retry targets only failed work and returning preserves completed work.

#### Scenario: Adding a single node
- **WHEN** an existing Panel accepts or refuses a node
- **THEN** the result is described as a node addition, success requires matching Panel readback, no untested data-path success is claimed and menu redraw does not hide the report.

#### Scenario: Interaction while a worker is running
- **WHEN** host-key confirmation or a hidden password is required
- **THEN** the prompt is visible before reading input, passwords are not echoed and credential-bearing subprocess output is not used as progress.

#### Scenario: Country entry precedes slow remote installation
- **WHEN** country is accepted and remote setup is still running
- **THEN** visible safe stages identify registration, remote deployment, verification and access cleanup, with timeout reported against the correct node rather than silent termination.

#### Scenario: No controlling terminal
- **WHEN** operation progress cannot use a controlling terminal
- **THEN** safe stage events and the terminal result still reach the operation's documented output sink instead of being silently discarded; positional commands acquire no interactive pause.

### Requirement: Durable secret-free deployment draft
The interactive flow SHALL persist accepted non-secret answers and reviewed plan revisions atomically with restrictive permissions. Restart and correctable preflight errors SHALL offer continuation or targeted correction without recollecting unrelated answers. Passwords, tokens, private keys and temporary SSH access SHALL NOT be retained in the draft. A plan draft SHALL hold topology, hosts and domains only: node display names are asked during onboarding and SHALL NOT be persisted with the plan.

#### Scenario: Restart during collection
- **WHEN** the process stops after accepting the second remote node's domain
- **THEN** a new invocation offers the saved draft, restores accepted non-secret answers after operator selection and asks again for any needed credentials.

#### Scenario: Correctable plan failure
- **WHEN** domain, name, DNS or certificate-budget validation fails before execution
- **THEN** the offending field and reason are shown, correction preserves other answers and dependent checks rerun before review.

#### Scenario: Abandon draft
- **WHEN** the operator selects a new plan instead of continuing
- **THEN** abandoning the draft does not uninstall, compensate or rerun any completed deployment operation.

#### Scenario: Saved plan carries no display names
- **WHEN** the operator reviews and saves a plan for several nodes
- **THEN** the stored draft holds their topology, hosts and domains, and no node display name appears in it.

### Requirement: Resume reconciles durable operation checkpoints
The flow SHALL checkpoint each Panel, local-node and remote-node operation and reconcile its actual state before confirmed continuation. A saved success alone SHALL NOT justify skipping verification or replaying mutations. Unreachable, incompatible or ambiguous state SHALL stop that operation with a recovery route while preserving independent completed work. A Worker SHALL retain its original plan checkpoint key through filtering, reporting and selective retry.

#### Scenario: Resume mixed topology
- **GIVEN** Panel and local Node are verified and the remote attempt was interrupted
- **WHEN** a new invocation resumes the reviewed plan
- **THEN** existing successful components are checked without reinstalling them, remote partial state is inspected under the temporary-access contract and only confirmed pending work runs.

#### Scenario: Changed installer or actual state
- **WHEN** a checkpoint schema is incompatible or readback conflicts with saved identity
- **THEN** automatic continuation is refused with the specific mismatch and a safe recovery path, without deleting or adopting unrelated resources.

#### Scenario: The first Worker stops without shifting a sibling
- **GIVEN** a reviewed plan with two Workers and the first is stopped during resume
- **WHEN** the second Worker is verified or retried
- **THEN** the installer uses the second Worker's original checkpoint key and reports the outcome for that Worker without reading or updating the first Worker's checkpoint on its behalf.

### Requirement: Mandatory failures survive interactive operation boundaries
Interactive execution SHALL preserve mandatory-step failure and compensation semantics. A failed prerequisite SHALL prevent dependent mutations even when the menu captures its exit status. Final status SHALL distinguish deployment readiness, verification uncertainty and cleanup failure; a generic menu handler SHALL NOT replace the operation diagnosis.

#### Scenario: Nested mandatory step fails under the menu
- **WHEN** a required local-node or firewall step fails inside a menu-started deployment
- **THEN** dependent phases do not run, required compensation executes once and a readable failed-stage report remains until return.

#### Scenario: Cleanup fails after registration
- **WHEN** Panel readback confirms registration but temporary-access removal cannot be verified
- **THEN** registration and cleanup are reported separately, overall completion is nonzero and retry does not blindly create a duplicate node.

### Requirement: Long waits keep a visible heartbeat

Progress reporting for a long wait SHALL keep emitting a liveness line for the whole wait, with the counter scoped to the current stage rather than capped across the session.

#### Scenario: A wait longer than the former cap still reports

- **GIVEN** a remote wait that outlasts the previous 59-notice cap
- **WHEN** the wait continues
- **THEN** liveness lines keep appearing and the operator can tell the session is alive

#### Scenario: A new stage starts a fresh counter

- **GIVEN** a stage that has already emitted its liveness lines
- **WHEN** the next stage starts waiting
- **THEN** its counter starts fresh and its notices are not suppressed by the previous stage

### Requirement: Diagnostics verify the host key

A retry or resume diagnostic connection SHALL verify the observed SSH host key against the recorded fingerprint and SHALL refuse on a mismatch, exactly as the onboarding reachability check does.

#### Scenario: A mismatched key is refused

- **GIVEN** a host whose key differs from `GOWAVE_SSH_FINGERPRINT`
- **WHEN** the diagnostic connection is attempted
- **THEN** it refuses before authenticating and reports the mismatch

#### Scenario: A matching key proceeds

- **GIVEN** a host whose key matches the recorded fingerprint
- **WHEN** the diagnostic connects
- **THEN** it proceeds and reports the inspection result

### Requirement: Stage budgets are measured against the stage that spent them

Every stage with a finite budget SHALL record its own start time, keep it until the timeout check, and attribute a timeout to the stage and host that spent it, including when progress is captured without a terminal.

#### Scenario: A shell stage that exceeds its budget is reported

- **GIVEN** a shell stage with a documented budget
- **WHEN** the stage runs longer than that budget
- **THEN** the documented notice names the stage and the host, and it appears in the terminal and in the captured output sink

#### Scenario: Recording the next stage keeps the previous start

- **GIVEN** a stage that has just started
- **WHEN** the flow moves to the next stage and runs its timeout check
- **THEN** the previous stage's start time is still readable and the timeout is measured from it

#### Scenario: Captured mode still measures worker stages

- **GIVEN** a run whose progress is captured and whose notice sink is not a terminal
- **WHEN** a worker stage starts and later times out
- **THEN** the worker stage was recorded and the timeout names it

### Requirement: An incomplete inspection is not an identity mismatch

A resume or retry inspection that could not reach the Panel or read the state SHALL report the result as unverified or unreadable, never as an identity mismatch, and SHALL offer the guidance for an incomplete inspection.

#### Scenario: Unreachable Panel is unreadable

- **GIVEN** a resume whose Panel inventory call times out or whose state file is missing
- **WHEN** the recheck finishes
- **THEN** the reported reason is unreadable and the guidance asks the operator to restore access or state, not to re-register the node

#### Scenario: A different recorded identity is a mismatch

- **GIVEN** a Panel that answers and holds a different node identity than the expected one
- **WHEN** the recheck finishes
- **THEN** the reported reason is identity and the guidance addresses the mismatch

### Requirement: Planner identity derives from installer content
The draft SHALL identify the installer that wrote it by a digest of the installer's own file contents rather than by repository history, so installers with identical files compare equal. On a mismatch the flow SHALL name the draft path and offer continuing anyway, starting a new plan, or leaving the draft in place. A draft holding a value this form no longer produces SHALL resume, and the next save SHALL record the digest.

#### Scenario: Identical installer after unrelated commits
- **GIVEN** a draft saved by an installer whose scripts are byte-identical to the one now running, although the repository gained commits that touched no installer file
- **WHEN** the flow offers the saved plan
- **THEN** the identity matches and the plan is restored with the usual continue choice, without a version warning.

#### Scenario: Edited planner offers a choice
- **GIVEN** a draft whose recorded planner identity differs from the running installer
- **WHEN** the flow reads the draft
- **THEN** it names the draft path and offers continuing anyway, starting a new plan that abandons the draft without touching the deployment, or leaving the draft untouched and returning to the menu, so starting a new deployment stays reachable.

#### Scenario: Draft written before the identity changed form
- **GIVEN** a draft whose identity field holds a value this installer no longer produces, such as a short commit hash
- **WHEN** the flow offers that draft
- **THEN** the plan is restored and the next save records the content-derived identity.

#### Scenario: Installer without a git checkout
- **GIVEN** the installer runs from an unpacked release with no repository metadata
- **WHEN** it computes its identity and later reads the draft it wrote
- **THEN** both values are the same content-derived identity and the draft resumes, instead of an absent value matching every other absent one.

### Requirement: Both installer journeys gate release on observed deployment outcomes
Release acceptance SHALL execute the shipped interactive installer for fresh Panel deployment with a local and remote node and for adding a new Worker to a provisioned Panel. It SHALL use actual input validation, SSH bootstrap, registration and Panel readback. Fixtures replacing those stages, process status and exit from the menu SHALL NOT satisfy this gate.

#### Scenario: Clean installation carries working DNS through prerequisite setup
- **GIVEN** a fresh Debian 13 host with working provider-style system DNS and no `systemd-resolved` package
- **WHEN** the quick-start wizard deploys the Panel, local node and remote node
- **THEN** the resolver package transition leaves DNS working for the next download without manual intervention, certificates are served, the Panel confirms both registrations, and no Worker wizard key or timer remains.

#### Scenario: A new Worker is registered with a hostname and a spaced name
- **GIVEN** a provisioned Panel with no record for the test Worker
- **WHEN** the operator flow enters a DNS name as SSH address and `NL 2` as the display name
- **THEN** the real registration stores that exact name and the validated IP, the wizard reports verified success, and readback on the Worker confirms removal of temporary authorization and timers.

#### Scenario: Missing evidence does not pass
- **WHEN** either required journey is blocked, unrun, or omits registration readback or Worker cleanup evidence
- **THEN** the release gate does not pass, even if diagnostics or a mocked journey report success.

### Requirement: Existing Panel is ready before Worker access
Before the add-node wizard opens access to a Worker, it SHALL verify authenticated access to the local Panel and read the node inventory. A successful health response alone SHALL NOT authorize onboarding. Failure SHALL identify incomplete provisioning, authentication failure, or unreadable inventory without printing credentials.

#### Scenario: Listening but unprovisioned Panel refuses onboarding
- **WHEN** a local Panel responds to health but has no usable admin credentials or cannot return its node list
- **THEN** the wizard points to completing or recovering Panel provisioning and does not request the Worker password or authorize a temporary key.

### Requirement: The Worker SSH fingerprint is independently verifiable and copyable
The wizard SHALL display the scanned `SHA256:` fingerprint alone on a line without trailing punctuation and SHALL require confirmation against a trusted source before granting temporary access. This applies to onboarding and retry.

#### Scenario: Copying the full fingerprint line introduces no punctuation
- **WHEN** an operator copies the displayed fingerprint line after checking it against the provider console
- **THEN** the copied value matches the expected input; a different key or unverified identity still grants no access.

### Requirement: Restored plans retain previously answered options
Resuming a draft SHALL distinguish missing options from recorded defaults, preserve recorded routing and registered-domain answers, and reuse certificate consent only when its reviewed scope is unchanged. The wizard SHALL NOT claim completion from active services without the required registration readback.

#### Scenario: Resuming a complete plan does not recollect options
- **WHEN** a draft already contains its routing and registered-domain answers and the certificate scope has not changed
- **THEN** the review shows the restored answers without recollecting them or repeating valid consent.

#### Scenario: Changed certificate scope requires renewed consent
- **WHEN** a restored plan is edited in a way that changes the certificate scope covered by earlier consent
- **THEN** the wizard requests consent for the new scope without resetting unrelated choices.
