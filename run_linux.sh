#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
mode="${1:-v2}"
case "$mode" in
  v1) script=v1_vulnerable.py ;;
  v2) script=v2_secured.py ;;
  *) echo 'Usage: bash run_linux.sh [v1|v2]'; exit 2 ;;
esac
[[ -x .venv-linux/bin/python ]] || { echo 'Run: bash setup_linux.sh'; exit 1; }
if [[ "$mode" == v2 ]]; then
  [[ -s cert.pem && -s key.pem ]] || { echo 'Run: bash setup_linux.sh'; exit 1; }
  if [[ -z "${JWT_SECRET:-}" ]]; then
    [[ -s .jwt_secret ]] || { echo 'Run: bash setup_linux.sh'; exit 1; }
    export JWT_SECRET="$(cat .jwt_secret)"
  fi
fi
exec .venv-linux/bin/python "$script"
