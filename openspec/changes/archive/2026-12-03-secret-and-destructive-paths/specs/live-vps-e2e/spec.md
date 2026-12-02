# Live VPS E2E delta

## ADDED Requirements

### Requirement: Redaction writes never follow symlinks

A redaction writer SHALL create its temporary file in the target directory with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`, write, fsync and rename over the target, so a pre-planted symlink cannot redirect captured output.

#### Scenario: A planted symlink is not followed

- **GIVEN** a symlink placed at the temporary path a redaction writer would use
- **WHEN** the writer runs
- **THEN** it refuses or replaces the temporary path without writing through the link, and the link target is unchanged

#### Scenario: Captured output is written atomically

- **WHEN** redaction completes
- **THEN** the target holds the redacted text, its mode is `0600`, and no temporary sibling remains
