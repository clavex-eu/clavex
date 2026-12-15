#!/usr/bin/env bash
# Isolated test databases only. Keep the fixture login distinct from runtime.
set -euo pipefail
umask 077
: "${TEST_DATABASE_URL:?setup required}" "${TEST_DATABASE_URL_RUNTIME:?runtime required}" "${TEST_REDIS_URL:?isolated Redis required}"
out=${1:?new JSONL output path required}
set -C
CLAVEX_REQUIRE_RESTRICTED_SSO=1 go test -mod=readonly -race -count=1 -timeout 12m -json -run '^TestSSOBrowserStateIsNotSessionCredential$' ./internal/handler >"$out"
jq -se 'any(.[]; .Test=="TestSSOBrowserStateIsNotSessionCredential" and .Action=="pass") and all(.[]; .Action!="skip" and .Action!="fail")' "$out"
