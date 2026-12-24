# Multi-stage build for RedirectAnalyzer (Topic #36, VNTU OPZIS)
# Uses Go 1.26 Alpine to remediate go1.25.5 stdlib SCA advisories reported by govulncheck.
FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/redirect-analyzer ./cmd/server

FROM alpine:3.21
RUN addgroup -S appgroup && adduser -S appuser -G appgroup \
    && mkdir -p /app/data && chown -R appuser:appgroup /app && chmod 0750 /app/data
WORKDIR /app
COPY --from=builder /out/redirect-analyzer /app/redirect-analyzer
COPY web ./web
COPY api ./api
USER appuser
EXPOSE 8080
ENV RA_ADDR=0.0.0.0:8080 \
    RA_DB_PATH=/app/data/redirect_analyzer.db \
    RA_STATIC_DIR=/app/web \
    RA_OPENAPI_PATH=/app/api/openapi.yaml \
    RA_RATE_LIMIT=60 \
    RA_SEED_DEMO=true
ENTRYPOINT ["/app/redirect-analyzer"]
