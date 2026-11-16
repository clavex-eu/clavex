#!/usr/bin/env bash
# Existing four public targets and tar.gz format; no upload or signing capability.
set -euo pipefail
release_version="${1:?version required}"
source_revision="${2:?full source revision required}"
output_dir="${3:-dist}"
[[ "$release_version" =~ ^[A-Za-z0-9._-]+$ ]] || { echo 'invalid version' >&2; exit 1; }
[[ "$source_revision" =~ ^[a-f0-9]{40}$ ]] || { echo 'full source revision required' >&2; exit 1; }
mkdir -p "$output_dir"
release_work="$(mktemp -d)"
trap 'rm -rf "$release_work"' EXIT
cp LICENSE FEATURES.md "$release_work/"
go run ./tools/notices -output "$release_work/THIRD_PARTY_NOTICES.txt"
cat packaging/notices/PAHO-EDL-NOTICE.txt >> "$release_work/THIRD_PARTY_NOTICES.txt"
printf '{"version":"%s","revision":"%s","module":"github.com/clavex-eu/clavex","toolchain":"%s"}\n' \
  "$release_version" "$source_revision" "$(go env GOVERSION)" > "$release_work/source.json"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  target_os="${target%/*}"; target_arch="${target#*/}"
  CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${release_version} -X main.commit=${source_revision}" \
    -o "$release_work/clavex" ./cmd/server
  tar -C "$release_work" -czf "$output_dir/clavex-${release_version}-${target_os}-${target_arch}.tar.gz" \
    clavex LICENSE FEATURES.md THIRD_PARTY_NOTICES.txt source.json
done
( cd "$output_dir" && sha256sum clavex-"${release_version}"-*.tar.gz > checksums.txt )
