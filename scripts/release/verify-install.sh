#!/bin/sh
set -eu
exec /usr/bin/python3 -IB "$(CDPATH= cd -- "$(dirname "$0")" && pwd)/verify_install.py" "$@"
