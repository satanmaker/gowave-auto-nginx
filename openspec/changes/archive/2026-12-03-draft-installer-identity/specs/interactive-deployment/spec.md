# interactive-deployment delta

## ADDED Requirements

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
