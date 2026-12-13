CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic

.PHONY: test clean

test: build/test_huffman
	./build/test_huffman

build/test_huffman: tests/test_huffman.cpp src/huffman.cpp src/huffman.h | build
	$(CXX) $(CXXFLAGS) -std=c++17 -Isrc tests/test_huffman.cpp src/huffman.cpp -o $@

build:
	mkdir -p build

clean:
	rm -f build/test_huffman
