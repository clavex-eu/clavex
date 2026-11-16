# Authenticated Debian security material; only reviewed CA/timezone payloads and
# their genuine package metadata enter the otherwise unchanged distroless base.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS system-material
RUN apt-get update && apt-get install -y --reinstall --no-install-recommends ca-certificates=20250419~deb12u2 tzdata=2026f-0+deb12u1 \
    && echo 'e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7  /etc/ssl/certs/ca-certificates.crt' | sha256sum -c - \
    && mkdir -p /out/dpkg \
    && dpkg-query -s ca-certificates > /out/dpkg/ca-certificates \
    && dpkg-query -s tzdata > /out/dpkg/tzdata \
    && cp /var/lib/dpkg/info/ca-certificates.md5sums /var/lib/dpkg/info/tzdata.md5sums /out/dpkg/ \
    && mkdir -p /out/debs /out/package-docs \
    && cd /out/debs \
    && apt-get download ca-certificates=20250419~deb12u2 tzdata=2026f-0+deb12u1 \
    && for package in ./*.deb; do dpkg-deb -x "$package" /out/package-docs; done

FROM golang:1.26.11-alpine@sha256:ae52b5bc6ed045a9ed26ab03dc19327a802a9cc9aa8b27ed57f5c6b60579b0bb AS builder
RUN apk update && apk upgrade --no-cache && apk add --no-cache git ca-certificates tzdata
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN mkdir -p /out && go run ./tools/notices -output /out/THIRD_PARTY_NOTICES.txt \
    && cat packaging/notices/PAHO-EDL-NOTICE.txt >> /out/THIRD_PARTY_NOTICES.txt
ARG VERSION=dev
ARG VCS_REF=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${VCS_REF}" -o /out/clavex ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/migrate ./cmd/migrate
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/seed ./cmd/seed

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=system-material /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=system-material /usr/share/zoneinfo/ /usr/share/zoneinfo/
COPY --from=system-material /out/package-docs/usr/share/doc/ca-certificates/ /usr/share/doc/ca-certificates/
COPY --from=system-material /out/package-docs/usr/share/doc/tzdata/ /usr/share/doc/tzdata/
COPY --from=system-material /out/dpkg/ /var/lib/dpkg/status.d/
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
