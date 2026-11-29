CARGO_FLAGS ?= -j2
RUFF ?= uvx ruff
BIN := target/release/pcap-anon

build:
	cargo build $(CARGO_FLAGS) --release

check:
	cargo test $(CARGO_FLAGS)

lint:
	cargo fmt --check
	cargo clippy $(CARGO_FLAGS) --all-targets -- -D warnings
	$(RUFF) check tests bench
	$(RUFF) format --check tests bench

# Needs uv. Rewrites the captures in tests/fixtures.
fixtures:
	uv run --no-project --with scapy==2.6.1 python tests/fixtures/make.py

# Needs tshark. Checks that no checksum or packet goes bad in the rewrite.
tshark: build
	python3 tests/tshark_check.py $(BIN)

# Needs hyperfine and tcprewrite (tcpreplay). Times both on a 100 MB capture
# with 100,000 hosts; pcap-anon both to a file, flushed to disk, and to
# standard output.
bench: build
	python3 bench/big.py target/bench.pcap 100
	printf '%064x\n' 7 > target/bench.key && chmod 600 target/bench.key
	hyperfine -N --warmup 1 --export-markdown target/bench.md \
		--prepare "rm -f target/bench-anon.pcap" \
		--prepare "true" \
		--prepare "rm -f target/bench-tcprewrite.pcap" \
		"$(BIN) -q --key target/bench.key target/bench.pcap target/bench-anon.pcap" \
		"$(BIN) -q --key target/bench.key target/bench.pcap -" \
		"tcprewrite --seed=7 --fixcsum -i target/bench.pcap -o target/bench-tcprewrite.pcap"
	ls -l target/bench.pcap target/bench-anon.pcap target/bench-tcprewrite.pcap

.PHONY: build check lint fixtures tshark bench
