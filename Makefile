CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic

.PHONY: all test clean

all: build/dsa

build/dsa: src/main.cpp src/huffman.cpp src/huffman.h src/lz77.cpp src/lz77.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 src/main.cpp src/huffman.cpp src/lz77.cpp -o $@

test: build/test_huffman build/test_lz77 build/dsa
	./build/test_huffman
	./build/test_lz77
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	./build/dsa compress README.md "$$tmp/test.huf"; \
	./build/dsa decompress "$$tmp/test.huf" "$$tmp/restored.md"; \
	cmp README.md "$$tmp/restored.md"; \
	printf 'ABABABA' > "$$tmp/input"; \
	./build/dsa compress --lz77 "$$tmp/input" "$$tmp/test.lz"; \
	./build/dsa decompress "$$tmp/test.lz" "$$tmp/restored.lz"; \
	cmp "$$tmp/input" "$$tmp/restored.lz"; \
	report=$$(./build/dsa compare "$$tmp/input"); \
	case "$$report" in *Huffman*LZ77*) ;; *) echo 'comparison output missing codec' >&2; exit 1;; esac; \
	touch "$$tmp/empty"; \
	empty_report=$$(./build/dsa compare "$$tmp/empty"); \
	case "$$empty_report" in *"Huffman: 6 bytes, ratio n/a"*"LZ77: 8 bytes, ratio n/a"*) ;; *) echo 'empty comparison metrics incorrect' >&2; exit 1;; esac; \
	if ./build/dsa compress README.md "$$tmp/restored.md" 2>/dev/null; then exit 1; fi; \
	cmp README.md "$$tmp/restored.md"

build/test_huffman: tests/test_huffman.cpp src/huffman.cpp src/huffman.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_huffman.cpp src/huffman.cpp -o $@

build/test_lz77: tests/test_lz77.cpp src/lz77.cpp src/lz77.h src/huffman.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_lz77.cpp src/lz77.cpp -o $@

build:
	mkdir -p build

clean:
	rm -f build/dsa build/test_huffman build/test_lz77
