.PHONY: all driver service test clean

all: driver service

driver:
	$(MAKE) -C driver

service:
	cargo build --release --manifest-path service/Cargo.toml

test:
	cargo test --manifest-path service/Cargo.toml

clean:
	$(MAKE) -C driver clean
	cargo clean --manifest-path service/Cargo.toml
