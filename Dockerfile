# Authenticated Debian security material; only reviewed CA/timezone payloads and
# their genuine package metadata enter the otherwise unchanged distroless base.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS system-material
ADD --checksum=sha256:b9f76b5271a7ac373fd5e7e1b5b826a71ddd702b42a0d104955ecb1acfffc94b https://deb.debian.org/debian-security/pool/updates/main/c/ca-certificates/ca-certificates_20250419~deb12u2_all.deb /tmp/ca-certificates.deb
# The runtime needs the public PEM bundle, not the package's maintainer scripts.
RUN dpkg-deb -x /tmp/ca-certificates.deb /ca-package \
    && mkdir -p /out/dpkg \
    && find /ca-package/usr/share/ca-certificates -name '*.crt' -type f -print0 \
        | LC_ALL=C sort -z | xargs -0 cat > /out/ca-certificates.crt \
    && echo 'e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7  /out/ca-certificates.crt' | sha256sum -c - \
    && dpkg-deb -e /tmp/ca-certificates.deb /ca-control \
    && sed '/^Package:/a Status: install ok installed' /ca-control/control > /out/dpkg/ca-certificates \
    && cp /ca-control/md5sums /out/dpkg/ca-certificates.md5sums \
    && dpkg-query -s tzdata > /out/dpkg/tzdata \
    && cp /var/lib/dpkg/info/tzdata.md5sums /out/dpkg/tzdata.md5sums

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS builder
RUN apk update && apk upgrade --no-cache && apk add --no-cache git ca-certificates tzdata
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN mkdir -p /out && go run ./tools/notices -output /out/THIRD_PARTY_NOTICES.txt \
    && cat packaging/notices/PAHO-EDL-NOTICE.txt >> /out/THIRD_PARTY_NOTICES.txt
ARG VERSION=dev
ARG VCS_REF=unknown
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${VCS_REF}" -o /out/clavex ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/migrate ./cmd/migrate
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/seed ./cmd/seed

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=system-material /out/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=system-material /ca-package/usr/share/doc/ca-certificates/ /usr/share/doc/ca-certificates/
COPY --from=system-material /out/dpkg/ /var/lib/dpkg/status.d/
COPY --from=system-material /usr/share/zoneinfo/ /usr/share/zoneinfo/
COPY --from=system-material /usr/share/doc/tzdata/copyright /usr/share/doc/tzdata/copyright
ARG VERSION=dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.version=$VERSION org.opencontainers.image.revision=$VCS_REF
COPY LICENSE FEATURES.md /usr/share/doc/clavex/
COPY --from=builder /out/THIRD_PARTY_NOTICES.txt /usr/share/doc/clavex/
COPY --from=builder /out/clavex /clavex
COPY --from=builder /out/migrate /migrate
COPY --from=builder /out/seed /seed
EXPOSE 8080
ENTRYPOINT ["/clavex"]
