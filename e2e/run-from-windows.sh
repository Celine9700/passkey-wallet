#!/usr/bin/env bash
# Run in Git Bash. Start the services in WSL and test them in a fresh Chrome profile on Windows.
# The script stops only the processes it started. Run it as run-from-windows.sh [distro] [screenshot dir].
set -euo pipefail
export MSYS_NO_PATHCONV=1
distro=${1:-Ubuntu-22.04}
# WALLET_DIR is the path of this project inside WSL.
root=${WALLET_DIR:-$(wsl -d "$distro" --exec bash -c 'echo ~/passkey-wallet' | tr -d '\r')}
work=$(mktemp -d)
mkdir -p "$work/tmp"
wsl -d "$distro" --cd "$root" --exec bash -c '[ ! -f ~/.local/seven-tools/env.sh ] || . ~/.local/seven-tools/env.sh; make -s e2e-build'
wsl -d "$distro" --cd "$root" --exec cat bin/e2e.exe > "$work/e2e.exe"
wsl -d "$distro" --cd "$root" --exec cat web/node_modules/axe-core/axe.min.js > "$work/axe.min.js"

# Closing this pipe tells WSL to stop both services.
coproc STACK { wsl -d "$distro" --cd "$root" --exec bash -c '
  d=$(mktemp -d); ./bin/wallet local >"$d/local.log" 2>&1 & a=$!; sleep 3
  ./bin/wallet serve -db "$d/wallet.db" -web web/dist -dev http://127.0.0.1:18546 >"$d/serve.log" 2>&1 & b=$!
  trap "kill $a $b 2>/dev/null; rm -rf $d" EXIT; echo ready; cat >/dev/null; tail -20 "$d/serve.log" >&2'; }
stack_pid=$STACK_PID
exec 3>&"${STACK[1]}"
cleanup() { exec 3>&-; eval "exec ${STACK[1]:-3}>&-" 2>/dev/null || true; wait "$stack_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
for _ in $(seq 60); do curl -fsS http://localhost:8787/v1/profile >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS http://localhost:8787/v1/profile >/dev/null

winwork=$(cygpath -w "$work")
TMP="$winwork\\tmp" TEMP="$winwork\\tmp" E2E_URL=http://localhost:8787/ E2E_OUT=${2:-} E2E_AXE="$winwork\\axe.min.js" \
  E2E_CHROME='C:\Program Files\Google\Chrome\Application\chrome.exe' "$work/e2e.exe" -test.v -test.timeout 4m
