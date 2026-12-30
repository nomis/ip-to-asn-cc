.PHONY: default debug release dev format clippy clean install

CARGO ?= cargo
PREFIX ?= /usr/local

default: debug

target:
	-btrfs subvolume create target
	mkdir -p target

debug: | target
	$(CARGO) build

release: | target
	$(CARGO) build --release

dev: format clippy

format: | target
	$(CARGO) fmt --verbose

clippy: | target
	$(CARGO) clippy

clean:
	rm -rf target
	$(CARGO) clean

install: release
	# This rebuilds everything again...
	#DESTDIR= $(CARGO) install --path . --no-track --root $(DESTDIR)$(PREFIX)
	install -D target/release/ip-to-asn-cc $(DESTDIR)$(PREFIX)/bin/ip-to-asn-cc
