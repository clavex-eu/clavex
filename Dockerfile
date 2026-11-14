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
FROM gcr.io/distroless/static-debian12:nonroot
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
