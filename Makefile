CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic
LDLIBS ?= -lminizip -lcrypto

.PHONY: all test clean

all: build/dsa

build/dsa: src/main.cpp src/huffman.cpp src/huffman.h src/lz77.cpp src/lz77.h src/scan.cpp src/scan.h src/integrity.cpp src/integrity.h src/protection.cpp src/protection.h src/log.cpp src/log.h src/stats.cpp src/stats.h src/secure_bytes.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 src/main.cpp src/huffman.cpp src/lz77.cpp src/scan.cpp src/integrity.cpp src/protection.cpp src/log.cpp src/stats.cpp -o $@ $(LDLIBS)

test: build/test_huffman build/test_lz77 build/test_scan build/test_integrity build/test_protection build/test_password_cli build/test_log build/test_stats build/dsa
	./build/test_huffman
	./build/test_lz77
	./build/test_scan
	./build/test_integrity
	./build/test_protection
	./build/test_password_cli
	./build/test_log
	./build/test_stats
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; mkdir -p "$$tmp/home"; export HOME="$$tmp/home" XDG_STATE_HOME="$$tmp/state"; \
	./build/dsa compress README.md "$$tmp/test.huf"; \
	./build/dsa verify "$$tmp/test.huf"; \
	./build/dsa decompress "$$tmp/test.huf" "$$tmp/restored.md"; \
	cmp README.md "$$tmp/restored.md"; \
	printf 'AB' > "$$tmp/ordered"; \
	./build/dsa compress "$$tmp/ordered" "$$tmp/checked.huf"; \
	dd if="$$tmp/checked.huf" of="$$tmp/raw.huf" bs=1 skip=36 status=none; \
	if ./build/dsa verify "$$tmp/raw.huf" >/dev/null 2>&1; then echo 'raw archive reported verified' >&2; exit 1; fi; \
	./build/dsa decompress "$$tmp/raw.huf" "$$tmp/raw-restored"; \
	cmp "$$tmp/ordered" "$$tmp/raw-restored"; \
	cp "$$tmp/checked.huf" "$$tmp/tampered.huf"; \
	dd if=/dev/zero of="$$tmp/tampered.huf" bs=1 seek=4 count=1 conv=notrunc 2>/dev/null; \
	if ./build/dsa verify "$$tmp/tampered.huf" >/dev/null 2>&1; then echo 'tampered digest accepted' >&2; exit 1; fi; \
	printf 'keep' > "$$tmp/preserved"; \
	if ./build/dsa decompress "$$tmp/tampered.huf" "$$tmp/preserved" >/dev/null 2>&1; then echo 'tampered archive restored' >&2; exit 1; fi; \
	test "$$(cat "$$tmp/preserved")" = keep; \
	if ./build/dsa decompress "$$tmp/tampered.huf" "$$tmp/absent" >/dev/null 2>&1; then echo 'tampered archive restored' >&2; exit 1; fi; \
	test ! -e "$$tmp/absent"; \
	printf 'ABABABA' > "$$tmp/input"; \
	./build/dsa compress --lz77 "$$tmp/input" "$$tmp/test.lz"; \
	./build/dsa verify "$$tmp/test.lz"; \
	dd if="$$tmp/test.lz" of="$$tmp/raw.lz" bs=1 skip=36 status=none; \
	if ./build/dsa verify "$$tmp/raw.lz" >/dev/null 2>&1; then echo 'raw LZ77 archive reported verified' >&2; exit 1; fi; \
	./build/dsa decompress "$$tmp/raw.lz" "$$tmp/raw-lz-restored"; \
	cmp "$$tmp/input" "$$tmp/raw-lz-restored"; \
	./build/dsa decompress "$$tmp/test.lz" "$$tmp/restored.lz"; \
	cmp "$$tmp/input" "$$tmp/restored.lz"; \
	report=$$(./build/dsa compare "$$tmp/input"); \
	case "$$report" in *Huffman*LZ77*) ;; *) echo 'comparison output missing codec' >&2; exit 1;; esac; \
	./build/test_scan --write-fixture "$$tmp/scan.zip"; \
	scan_report=$$(./build/dsa scan "$$tmp/scan.zip"); \
	case "$$scan_report" in *"Directory BFS:"*"Suffix counts (BST in-order)"*) ;; *) echo 'ZIP scan CLI output missing expected report' >&2; exit 1;; esac; \
	touch "$$tmp/empty"; \
	empty_report=$$(./build/dsa compare "$$tmp/empty"); \
	case "$$empty_report" in *"Huffman: 6 bytes, ratio n/a"*"LZ77: 8 bytes, ratio n/a"*) ;; *) echo 'empty comparison metrics incorrect' >&2; exit 1;; esac; \
	if ./build/dsa compress README.md "$$tmp/restored.md" 2>/dev/null; then exit 1; fi; \
	cmp README.md "$$tmp/restored.md"; \
	printf 'All tests passed\n'

build/test_huffman: tests/test_huffman.cpp src/huffman.cpp src/huffman.h src/secure_bytes.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_huffman.cpp src/huffman.cpp -o $@ -lcrypto

build/test_lz77: tests/test_lz77.cpp src/lz77.cpp src/lz77.h src/huffman.h src/secure_bytes.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_lz77.cpp src/lz77.cpp -o $@ -lcrypto

build/test_scan: tests/test_scan.cpp src/scan.cpp src/scan.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_scan.cpp src/scan.cpp -o $@ $(LDLIBS)

build/test_integrity: tests/test_integrity.cpp src/integrity.cpp src/integrity.h src/huffman.cpp src/lz77.cpp src/secure_bytes.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_integrity.cpp src/integrity.cpp src/huffman.cpp src/lz77.cpp -o $@ -lcrypto

build/test_protection: tests/test_protection.cpp src/protection.cpp src/protection.h src/integrity.cpp src/integrity.h src/huffman.cpp src/lz77.cpp src/secure_bytes.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_protection.cpp src/protection.cpp src/integrity.cpp src/huffman.cpp src/lz77.cpp -o $@ -lcrypto

build/test_password_cli: tests/test_password_cli.cpp src/protection.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_password_cli.cpp -o $@ -lutil

build/test_log: tests/test_log.cpp src/log.cpp src/log.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_log.cpp src/log.cpp -o $@

build/test_stats: tests/test_stats.cpp src/stats.cpp src/stats.h src/log.cpp src/log.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_stats.cpp src/stats.cpp src/log.cpp -o $@

build:
	mkdir -p build

clean:
	rm -f build/dsa build/test_huffman build/test_lz77 build/test_scan build/test_integrity build/test_protection build/test_password_cli build/test_log build/test_stats
