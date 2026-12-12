.PHONY: test build e2e

RUST_BIN := $(CURDIR)/rust/vulnscan/target/debug/vulnscan

test:
	cargo test --manifest-path rust/vulnscan/Cargo.toml
	cargo build --manifest-path rust/vulnscan/Cargo.toml
	SCANNER_RUST_BIN=$(RUST_BIN) go test ./...

build:
	cargo build --release --locked --manifest-path rust/vulnscan/Cargo.toml
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/twin-scan ./cmd/twin-scan

e2e:
	bash scripts/e2e-mock.sh
