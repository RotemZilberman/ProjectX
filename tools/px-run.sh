#!/usr/bin/env bash
# ProjectX entry point. Run tools/px-run.sh --help for all commands.
#   tools/px-run.sh new      <target-id>                 create targets/<id>/ (then YOU fill SCOPE.md)
#   tools/px-run.sh campaign <target-id> [product] --stage all --days 3   every stage, unattended
#   tools/px-run.sh pipeline <target-id> [product] [max-iterations] [model]   agents, then evidence review
#   tools/px-run.sh run      <target-id>                 review existing records only
#
# Env: PX_RECON_SECONDS (300), PX_ITER_SECONDS (1800 per emulate iteration), PX_AUTO=1 to auto-approve
#      tool permissions that opencode.json does not deny.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} == training ]]; then shift; fi
if [[ $# == 0 ]]; then set -- --help; fi
exec python3 -I -B tools/px-training.py "$@"
