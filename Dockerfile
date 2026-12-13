# Twin Scan: one linux/amd64 image, two agents, one HTTP server.
# Base tags checked against Docker Hub on 2026-12-12 (HTTP 200):
#   golang:1.22.12-alpine
#   rust:1.83.0-alpine
#   alpine:3.21.3
# Build with a versioned tag, not latest:
#   docker build --platform linux/amd64 -t twin-scan:0.1.2 .

FROM --platform=linux/amd64 golang:1.22.12-alpine AS go-build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/twin-scan ./cmd/twin-scan

FROM --platform=linux/amd64 rust:1.83.0-alpine AS rust-build
WORKDIR /src
RUN apk add --no-cache musl-dev
COPY rust/vulnscan/Cargo.toml rust/vulnscan/Cargo.lock ./
COPY rust/vulnscan/src ./src
RUN cargo build --release --locked

FROM --platform=linux/amd64 alpine:3.21.3
RUN apk add --no-cache ca-certificates git curl \
    && addgroup -S scanner \
    && adduser -S -G scanner -h /tmp scanner
COPY --from=go-build /out/twin-scan /usr/local/bin/twin-scan
COPY --from=rust-build /src/target/release/vulnscan /usr/local/bin/vulnscan
COPY scripts/start.sh /usr/local/bin/start.sh
RUN chmod 755 /usr/local/bin/twin-scan /usr/local/bin/vulnscan /usr/local/bin/start.sh
USER scanner
ENV HOME=/tmp \
    GIT_TERMINAL_PROMPT=0 \
    SCANNER_RUST_BIN=/usr/local/bin/vulnscan \
    PORT=8080 \
    QUALITY_MODEL=Qwen/Qwen3.8-Max \
    VULN_MODEL=deepseek-ai/DeepSeek-V4-Pro \
    SCANNER_MAX_TOKENS=1024 \
    SCANNER_MODEL_TIMEOUT=90 \
    SCANNER_VULN_TIMEOUT=300 \
    SCANNER_BATCH_BYTES=24576 \
    SCANNER_MAX_BATCHES=6
EXPOSE 8080
# GMI's sample images set CMD and do not set ENTRYPOINT. v0.1.0 (ENTRYPOINT
# only) and v0.1.1 (both, plus a template Start Command of the binary) left
# nothing listening: PID 1 stayed /sbin/init plus envd. CMD is the start
# script. It stays in the foreground when it is PID 1, and otherwise
# backgrounds the server and waits for /health.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1
CMD ["/usr/local/bin/start.sh"]
