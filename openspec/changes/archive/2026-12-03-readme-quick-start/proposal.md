# Proposal

## Why

The commands to download and launch the installer are buried in the full operator guide. A reader who has already prepared a VPS should be able to start the interactive setup without searching the guide.

## What Changes

- Add a short Quick start / Быстрый старт section before the contents in both README versions, with one copyable block that clones `main`, enters `gowave-auto-nginx`, and runs `sudo ./gowave-auto.sh`.
- Briefly identify the target VPS, prerequisites, and what to select in the menu. Link to the existing preparation and installation instructions rather than duplicating them.
- Keep the detailed installation sequence and the rest of the guide intact.

## Capabilities

### New Capabilities

None. This is a documentation-only change with `skip_specs: true`.

### Modified Capabilities

None. The setup wizard and installer CLI contracts stay unchanged.

## Impact

`README.md`, `README.ru.md`, and their offline documentation tests. No changes to scripts, supported platforms, dependencies, or deployment behavior.
