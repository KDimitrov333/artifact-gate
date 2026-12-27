default: check

check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

smoke-test:
    cargo run -p artifact-gate-cli --release -- --smoke-test

demo:
    cargo run -p artifact-gate-cli --release -- --demo

verify-contracts:
    cargo run -p artifact-gate-cli --release -- verify-contracts

bench:
    python3 benchmarks/compare_engines.py

docker-build:
    docker build -f docker/Dockerfile -t artifact-gate:latest .
