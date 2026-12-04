# Proposal

## Why

Filtering a stopped Worker shifts later Workers onto the wrong saved checkpoint, and resume can repair Panel associations before confirming which machine it is reconciling. A resume must not mutate another Worker's records or restart a verified sibling.

## What Changes

- Carry the saved plan key through Worker filtering, readback, result reporting and selective retry.
- Bind new Worker checkpoints to an identity observed over trusted SSH and check that binding before adopting or changing the Worker's registration.
- Stop only the affected Worker if the machine differs or the evidence is missing or unreadable; preserve its registration and give the operator a recovery route. Never silently bind a legacy checkpoint to the current machine.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `interactive-deployment`: preserve the original checkpoint key throughout Worker resume and selective retry.
- `panel-node-integration`: require current Worker identity evidence before reconciliation can adopt or change existing Panel associations.

## Impact

Affects draft checkpoint handling and the interactive Worker's SSH readback and resume path. Existing drafts remain readable. No new CLI command, persistent SSH credential, upstream API modification or change to `node reapply` is included.
