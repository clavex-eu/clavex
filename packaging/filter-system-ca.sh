#!/bin/sh
# Cap the vendor CA set at previously admitted authorities. This does not
# restore roots removed by the vendor or change the backend trust store.
set -eu
allowed="$1"
find /usr/share/ca-certificates -type f -name '*.crt' > /tmp/clavex-ca-files
kept=0
removed=0
while IFS= read -r cert; do
  sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/ { /-----/!p; }' "$cert" \
    | base64 -d > /tmp/clavex-ca.der
  test -s /tmp/clavex-ca.der
  fingerprint="$(sha256sum /tmp/clavex-ca.der)"
  fingerprint="${fingerprint%% *}"
  if grep -Fqx "$fingerprint" "$allowed"; then
    kept=$((kept + 1))
  else
    relative="${cert#/usr/share/ca-certificates/}"
    awk -v name="$relative" '{ if ($0 == name) print "!" $0; else print }' \
      /etc/ca-certificates.conf > /tmp/clavex-ca.conf
    mv /tmp/clavex-ca.conf /etc/ca-certificates.conf
    rm "$cert"
    removed=$((removed + 1))
  fi
done < /tmp/clavex-ca-files
# The immutable reviewed vendor base has 121 certificates, 108 previously
# admitted and not explicitly retired. Fail the build if package resolution changes this reviewed set.
if [ "$kept" -ne 108 ] || [ "$removed" -ne 13 ]; then
  echo "unexpected CA material; explicit trust review required" >&2
  exit 1
fi
update-ca-certificates --fresh
printf 'previously-admitted vendor roots retained=%s; unapproved additions removed=%s\n' \
  "$kept" "$removed" > /usr/share/doc/clavex/CA_POLICY_RESULT.txt
rm /tmp/clavex-ca-files /tmp/clavex-ca.der
