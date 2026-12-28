#!/usr/bin/env bash
# ProjectX runner. See tools/px-run.sh --help for the evidence commands.
#   tools/px-run.sh pipeline <target-id> "<product or repo>" [max-iterations] [model]
#                                                       scope gate, recon, emulate, then one evidence review
#   tools/px-run.sh run     <target-id>                 review existing records and tool reports only
#   tools/px-run.sh new     <target-id>                 create targets/<id>/ from templates (then YOU fill SCOPE.md)
#   tools/px-run.sh recon   <target-id> "<product or repo>" [model]   Stage 1, hard time box (default 300 s)
#   tools/px-run.sh emulate <target-id> [max-iterations] [model]      Stage 2 loop until RUNNING_VERIFIED / BLOCKED
#   tools/px-run.sh training demo [--no-inference]      bundled sorter with hosted free models by default
#
# Env: PX_RECON_SECONDS (300), PX_ITER_SECONDS (1800 per emulate iteration), PX_AUTO=1 to auto-approve
#      tool permissions that opencode.json does not deny.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
cmd=${1:-}; t=${2:-}
px() { python3 -I -B tools/px-training.py "$@"; }
if [[ $cmd != recon && $cmd != emulate && $cmd != pipeline ]]; then
  if [[ $cmd == training ]]; then shift; fi
  if [[ $# == 0 ]]; then set -- --help; fi
  exec python3 -I -B tools/px-training.py "$@"
fi
[[ -n "$cmd" && -n "$t" ]] || { sed -n '2,13p' "$0"; exit 1; }
[[ $t =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$ && ! -L targets && ! -L targets/$t ]] || {
  echo "Invalid target directory" >&2; exit 2;
}
T=targets/$t
AUTO=(); [[ "${PX_AUTO:-0}" == 1 ]] && AUTO=(--auto)

# Signal a process and everything it started. Killing only the shell would leave the agent running.
kill_tree() { local child; for child in $(pgrep -P "$1"); do kill_tree "$child" "$2"; done
  kill "-$2" "$1" 2>/dev/null || true; }

# run a command with a wall-clock limit (macOS has no `timeout` by default)
with_timeout() { local secs=$1 pid watcher rc=0; shift; "$@" & pid=$!
  ( sleep "$secs"; echo "== time box of ${secs}s reached" >&2
    kill_tree "$pid" TERM; sleep 5; kill_tree "$pid" KILL ) </dev/null >/dev/null & watcher=$!
  wait "$pid" || rc=$?; kill_tree "$watcher" TERM; wait "$watcher" 2>/dev/null || true; return "$rc"; }

# Call `opencode` through the team alias (opencode -> unlimited-opencode).
# Aliases only exist in interactive shells, so run it via `zsh -ic`. The
# "$@" is passed as positional parameters, NOT interpolated into the command
# string: each argument stays one word, so spaces/quotes survive. The wrapper
# itself forwards argv as a list (watcher.py `_opencode_argv`), and its `run`
# subcommand is the quota-aware one-shot path.
oc() { zsh -ic 'opencode "$@"' opencode "$@"; }

scope_ok() {
  python3 -I -B tools/px_training/scope.py "$T"
}
status()   { head -1 "$T/EMULATION.md" 2>/dev/null || echo "STATUS: NOT_STARTED"; }

model_args() { M=(); if [[ -n "${1:-}" ]]; then M=(-m "$1"); fi; }
require_scope() { scope_ok || { echo "No valid SCOPE.md in $T (authorization basis not filled in). Stopping."; exit 2; }
  mkdir -p "$T/work/logs"; }

recon_stage() {
  local name=$1; model_args "${2:-}"
  with_timeout "${PX_RECON_SECONDS:-300}" oc run --agent px-recon ${M[@]+"${M[@]}"} ${AUTO[@]+"${AUTO[@]}"} \
    --title "px-recon $t" \
    "Target id: $t. Product/project: $name. Follow your instructions and write $T/RECON.md. Time box: ${PX_RECON_SECONDS:-300} seconds." \
    | tee "$T/work/logs/recon-$(date +%Y%m%d-%H%M%S).log" || true
}

emulate_stage() {
  local max=$1 i s; model_args "${2:-}"
  for i in $(seq 1 "$max"); do
    s=$(status); echo "== iteration $i/$max  [$s]"
    [[ $s == *RUNNING_VERIFIED* || $s == *BLOCKED_NEEDS_HUMAN* ]] && break
    with_timeout "${PX_ITER_SECONDS:-1800}" oc run --agent px-emulate ${M[@]+"${M[@]}"} ${AUTO[@]+"${AUTO[@]}"} \
      --title "px-emulate $t #$i" \
      "Target id: $t. Iteration $i of $max. Read $T/RECON.md, $T/EMULATION.md and the tail of $T/ATTEMPTS.md, then continue the emulation loop. Update EMULATION.md (first line STATUS), ATTEMPTS.md and DEBUG.md before you finish." \
      | tee "$T/work/logs/emulate-$i-$(date +%Y%m%d-%H%M%S).log" || true
  done
  echo "== final: $(status)"
}

# An unedited template or a missing file does not count as research.
has_research() { px records "$t" --check research --allow-partial >/dev/null; }

case $cmd in
  recon)
    require_scope
    recon_stage "${3:?product or repo name}" "${4:-}"
    echo "== RECON.md written? $(has_research && echo yes || echo NO)" ;;

  emulate)
    require_scope
    emulate_stage "${3:-20}" "${4:-}" ;;

  pipeline)
    name=${3:?product or repo name}; max=${4:-20}
    [[ $max =~ ^[1-9][0-9]{0,2}$ ]] || { echo "Use 1 to 999 iterations" >&2; exit 2; }
    [[ -d $T ]] || px new "$t"
    require_scope
    if has_research; then echo "== stage 1: keeping the existing RECON.md"
    else echo "== stage 1: recon"; recon_stage "$name" "${5:-}"; fi
    if has_research; then echo "== stage 2: emulate"; emulate_stage "$max" "${5:-}"
    else echo "== stage 2 skipped: RECON.md was not written"; fi
    # Review even an incomplete or blocked target, so the gaps are recorded. Exit 1 means review is needed.
    echo "== stage 3: evidence review"
    px run "$t" --task "Full pipeline review" --require research emulation attempts debug ;;
esac
