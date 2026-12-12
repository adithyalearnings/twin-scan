# Twin Scan: one linux/amd64 image, two agents, one HTTP server.
# Base tags checked against Docker Hub on 2026-12-12 (HTTP 200):
#   golang:1.22.12-alpine
#   rust:1.83.0-alpine
#   alpine:3.21.3
# Build with a versioned tag, not latest:
#   docker build --platform linux/amd64 -t twin-scan:0.1.0 .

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
USER scanner
ENV HOME=/tmp \
    GIT_TERMINAL_PROMPT=0 \
    SCANNER_RUST_BIN=/usr/local/bin/vulnscan \
    PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/twin-scan"]
