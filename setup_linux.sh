#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
command -v python3 >/dev/null || { echo 'Install Python 3 first.'; exit 1; }
umask 077
if ! python3 -m venv .venv-linux; then
  echo 'Ubuntu/Debian: sudo apt install python3 python3-venv python3-pip'
  exit 1
fi
.venv-linux/bin/python -m pip install -r requirements.txt
if [[ ! -s cert.pem || ! -s key.pem ]]; then
  .venv-linux/bin/python generate_cert.py
fi
if [[ ! -s .jwt_secret ]]; then
  .venv-linux/bin/python -c 'import secrets; print(secrets.token_hex(32))' > .jwt_secret
fi
chmod 600 key.pem .jwt_secret
echo 'Ready. Run: bash run_linux.sh v2  (or v1)'
