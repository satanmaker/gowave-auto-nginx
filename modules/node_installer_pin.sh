#!/usr/bin/env bash
# modules/node_installer_pin.sh - the one authoritative pin of the upstream
# GoWave Node installer (aaaSaZaN/gowave-node).
#
# Every consumer resolves the commit and its digest from this table and carries
# no copy of them: the manager (through modules/node.sh), the streamed Worker
# script (gowave-node-auto.sh), and the Podman acceptance harness
# (tools/podman_e2e/aio.py), which reads this file rather than injecting a
# literal of its own. A pin bump is one edit here.
set -Eeuo pipefail

GOWAVE_NODE_INSTALLER_PIN_COMMIT="7b3514d1ab8c674050597820d52d55525d4bece7"
GOWAVE_NODE_INSTALLER_PIN_SHA256="9a524f1383d3a6a8be42ac370699b0ec6725678ece4abe5b5bc61e8c2af682d0"
