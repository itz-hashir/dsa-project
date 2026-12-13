CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic

.PHONY: all test clean

all: build/dsa

build/dsa: src/main.cpp src/huffman.cpp src/huffman.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 src/main.cpp src/huffman.cpp -o $@

test: build/test_huffman build/dsa
	./build/test_huffman
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	./build/dsa compress README.md "$$tmp/test.huf"; \
	./build/dsa decompress "$$tmp/test.huf" "$$tmp/restored.md"; \
	cmp README.md "$$tmp/restored.md"; \
	if ./build/dsa compress README.md "$$tmp/restored.md" 2>/dev/null; then exit 1; fi; \
	cmp README.md "$$tmp/restored.md"

build/test_huffman: tests/test_huffman.cpp src/huffman.cpp src/huffman.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_huffman.cpp src/huffman.cpp -o $@

build:
	mkdir -p build

clean:
	rm -f build/dsa build/test_huffman
