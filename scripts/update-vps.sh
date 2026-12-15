#!/usr/bin/env bash
set -euo pipefail

SERVER="${1:-root@109.199.121.248}"

ssh -o BatchMode=yes "$SERVER" "cd /opt/dashboard-mikrotik && bash deploy/install.sh"
