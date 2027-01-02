# Third-Party Notices and License Scope

## License Scope

Copyright (C) 2026 GoWave Auto NGINX contributors.

Original code, configuration templates, test suites, and documentation authored by GoWave Auto NGINX contributors are licensed under the [GNU General Public License v3.0](LICENSE) (GNU GPL-3.0-only).

This grant applies strictly to original materials created for this project. It does not relicense third-party or inherited software.

---

## Upstream Compatibility & Separate Components

GoWave Auto NGINX interacts with separately obtained and deployed upstream components exclusively as independent processes across documented network protocols, REST APIs, and system interfaces.

### GoWave Panel & GoWave Node
- **Upstream Authors**: aaaSaZaN and GoWave contributors
- **Repositories**: [GoWave](https://github.com/aaaSaZaN/gowave) and [GoWave Node](https://github.com/aaaSaZaN/gowave-node)
- **License**: GNU Affero General Public License v3.0 (GNU AGPL-3.0)
- **Interaction Model**: GoWave Auto NGINX acts as an external orchestrator and lifecycle manager (`GOWAVE_PROXY=external`). It interacts with GoWave Panel exclusively via HTTP/HTTPS REST APIs and manages its systemd service. GoWave Node is orchestrated via its official installer script, systemd configuration, and standard environment variables. Neither GoWave nor GoWave Node source code is modified, linked statically, or embedded into GoWave Auto NGINX binaries.

### Xray-core
- **Upstream Project**: [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
- **License**: Mozilla Public License 2.0 (MPL-2.0)
- **Attribution**: Copyright (c) Xray-core authors. Used as an independent supervised daemon via `gowave-node`.

### NGINX
- **Upstream Project**: [NGINX](https://nginx.org)
- **License**: 2-clause BSD-like license
- **Attribution**: Copyright (C) Igor Sysoev, NGINX Inc.

### Certbot
- **Upstream Project**: [EFF Certbot](https://github.com/certbot/certbot)
- **License**: Apache License 2.0
- **Attribution**: Copyright (C) Electronic Frontier Foundation and other contributors.

### MetaCubeX/mihomo (fetched by the acceptance suite, never redistributed)
- **Upstream Project**: [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)
- **License**: GNU General Public License v3.0 (GNU GPL-3.0)
- **Use**: the Podman acceptance suite downloads a pinned release to carry real client traffic through a subscription. The binary is never shipped, vendored or redistributed by this project or by the installer.

### SagerNet/sing-box (fetched by the acceptance suite, never redistributed)
- **Upstream Project**: [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- **License**: GNU General Public License v3.0 (GNU GPL-3.0)
- **Use**: same as mihomo — a pinned release fetched by the acceptance suite for a real client, never shipped or redistributed.

---

## Superpowers

[obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61efd8bee711a6ffe30df679cf6195/skills) — engineering skills and supporting materials. The following notice applies to upstream materials, including those adapted for this project.

```text
MIT License

Copyright (c) 2025 Jesse Vincent

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Retained Upstream Attributions

### 3x-ui-auto-nginx
- **Upstream Project**: [3x-ui-auto-nginx](https://github.com/xPROMSx/3x-ui-auto-nginx)
- **License**: GNU General Public License v3.0 (GNU GPL-3.0-only)
- **Attribution**: Copyright (C) 2026 xPROMSx contributors.

### mozaroc
- **Upstream Reference**: [mozaroc/3x-ui-pro](https://github.com/mozaroc/3x-ui-pro)
- **Attribution**: Copyright (C) mozaroc. Predecessor and reference fork for earlier 3x-ui infrastructure automation.

### MHSanaei (3x-ui)
- **Upstream Project**: [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui)
- **License**: GNU General Public License v3.0 (GNU GPL-3.0)
- **Attribution**: Copyright (C) MHSanaei and contributors.

### legiz-ru subscription templates (fetched, never redistributed)

- **Upstream**: [remnawave/templates](https://github.com/remnawave/templates), directory `by-legiz/subscription-templates/` on branch `main`
- **License**: none declared by the upstream project at the time of writing
- **Use**: the installer fetches a chosen template from the upstream `main` branch at the operator's request and applies it to the Panel's own `Default` subscription template. Nothing is vendored in this repository, no copy is redistributed, and the SHA-256 of the bytes applied is recorded in the installation state and evidence. The compiled-in seed is never modified.

### Adapted guidance (no source copied)

The failure-path, deletion-guard, bulk-edit-anchoring and acceptance-evidence
rules in `AGENTS.md` were reworked from the following projects. No source file,
script or skill was copied; the rules are restatements in this codebase's own
terms.

- **konstruktoid/agent-instructions-skills** — [repository](https://github.com/konstruktoid/agent-instructions-skills), Apache License 2.0, Copyright (C) konstruktoid and contributors. Origin of the strict-mode, `EXIT`-trap and destructive-path material.
- **wshobson/agents** — [repository](https://github.com/wshobson/agents), MIT License, Copyright (c) 2024 Seth Hobson. Origin of the acceptance-evidence and instruction-authoring rules.
- **Aider-AI/aider** — [repository](https://github.com/Aider-AI/aider), Apache License 2.0, Copyright (C) Aider-AI contributors. Origin of the bounded repair-loop rule, the unique-anchor rule for bulk edits, and the habit of keeping run artifacts out of what the agent reads.
