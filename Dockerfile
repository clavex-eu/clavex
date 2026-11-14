# Debian's authenticated, versioned CA package corrects DLA-4845-1. The pinned
# distroless base below still ships deb12u1. Only its CA material/package record
# is replaced; no shell, apt, OpenSSL runtime or additional authority is added.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS ca-material
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates=20250419~deb12u2 \
    && echo 'e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7  /etc/ssl/certs/ca-certificates.crt' | sha256sum -c - \
    && mkdir -p /out/dpkg \
    && dpkg-query -s ca-certificates > /out/dpkg/ca-certificates \
    && cp /var/lib/dpkg/info/ca-certificates.md5sums /out/dpkg/ca-certificates.md5sums

# ── Build stage ───────────────────────────────────────────────────────────────
FROM golang:1.26.11-alpine AS builder

RUN apk update && apk upgrade --no-cache && apk add --no-cache git ca-certificates tzdata

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN mkdir -p /out && go run ./tools/notices -output /out/THIRD_PARTY_NOTICES.txt

ARG VERSION=dev
ARG VCS_REF=unknown

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${VCS_REF}" \
    -o /out/clavex ./cmd/server

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /out/migrate ./cmd/migrate

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /out/seed ./cmd/seed

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# This exact base has only a concatenated system bundle (no per-root files or
# hashed certificate links). Preserve the distroless package inventory format.
COPY --from=ca-material /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=ca-material /usr/share/doc/ca-certificates/copyright /usr/share/doc/ca-certificates/copyright
COPY --from=ca-material /out/dpkg/ /var/lib/dpkg/status.d/
ARG VERSION=dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$VCS_REF
COPY LICENSE FEATURES.md /usr/share/doc/clavex/
COPY --from=builder /out/THIRD_PARTY_NOTICES.txt /usr/share/doc/clavex/

COPY --from=builder /out/clavex /clavex
COPY --from=builder /out/migrate /migrate
COPY --from=builder /out/seed /seed

EXPOSE 8080

ENTRYPOINT ["/clavex"]
