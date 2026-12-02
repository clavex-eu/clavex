#!/bin/sh
set -eu
export LC_ALL=C
origin=${CLAVEX_API_ORIGIN:-}
case "$origin" in
    *[![:print:]]*) echo 'CLAVEX_API_ORIGIN must be a single printable origin' >&2; exit 1 ;;
esac
# Permit an origin only, never executable configuration, paths or credentials.
if [ -n "$origin" ] && ! printf '%s\n' "$origin" | grep -Eq '^https?://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?/?$'; then
    echo 'CLAVEX_API_ORIGIN must be an HTTP(S) origin without path or credentials' >&2
    exit 1
fi
umask 022
printf 'window.__CLAVEX_RUNTIME_CONFIG__ = {"apiOrigin":"%s"};\n' "$origin" > /tmp/clavex-runtime-config.js
