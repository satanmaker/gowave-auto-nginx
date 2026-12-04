# Proposal

## Why

Managed NGINX HTTP listeners can inherit request logging, and the subscription refusal acceptance case currently requires raw targets to appear in an access log. Dashboard prefixes and subscription identifiers must not enter logs or diagnostic bundles just to prove a request was refused.

## What Changes

- Give managed HTTP listeners a safe request logging policy on Master and Worker, including HTTP-01, cover and optional Vision fallback. Keep a fixed-category refusal event with its outcome; keep normal Panel and transport access logging off.
- Keep the existing TCP Stream log and its rotation. Preserve a safe cover audit with the restored client address, without recording request text.
- Collect explicitly allowed diagnostic facts instead of raw journals or command transcripts followed by redaction. Verify both emitted records and exported artifacts using synthetic markers.
- Change `SUB-EDGE-BAD` to require safe refusal evidence while retaining its connection-close assertion. No change to routing, authentication, cookies, subscription URLs or historical log files.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `traffic-routing`: preserve Stream diagnostics and specify safe managed HTTP access and error logging.
- `podman-e2e`: require refusal evidence and prove that request data is absent from emitted logs and the failure bundle.
- `live-vps-e2e`: replace unstructured diagnostic excerpts with explicitly allowed facts.

## Impact

Master NGINX renderer, Worker payload, managed configuration activation paths, Podman and live VPS collectors, acceptance catalog and operator log documentation. Consumers of the managed HTTP/cover logs and diagnostic bundles must use the new fields instead of parsing request lines or journal excerpts. No upstream source changes or new dependencies.
