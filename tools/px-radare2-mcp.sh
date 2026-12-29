#!/usr/bin/env bash
# Start radare2-mcp (an existing MCP server) in the offline toolbox, for the target named by PX_TARGET.
# It sees only that target's work/ folder, read-only. Few tools are listed, because each one costs context.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
if [[ ! ${PX_TARGET:-} =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]]; then echo "Set PX_TARGET to one target" >&2; exit 1; fi
work=$root/targets/$PX_TARGET/work
if [[ ! -d $work || $(cd "$work" && pwd -P) != "$work" ]]; then echo "No work folder for this target" >&2; exit 1; fi
tools=()
for tool in open_file analyze list_functions list_imports list_strings xrefs_to decompile_function disassemble_function; do tools+=(-e "$tool"); done
exec docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --pids-limit 128 --memory 3g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 -v "$work:$work:ro" projectx-toolbox:1 \
  sh -c 'mkdir -p "$HOME" && exec r2mcp "$@"' sh -n -N -g none -s "$work" "${tools[@]}"
