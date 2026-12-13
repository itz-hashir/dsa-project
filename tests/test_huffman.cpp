#include "huffman.h"

#include <iostream>
#include <numeric>
#include <stdexcept>

using huffman::Bytes;

void check(bool passed, const char* message) {
    if (!passed) {
        throw std::runtime_error(message);
    }
}

void reject(const Bytes& archive, const char* message) {
    try {
        huffman::decompress(archive);
    } catch (const std::runtime_error&) {
        return;
    }
    throw std::runtime_error(message);
}

int main() {
    try {
        const Bytes empty = {'H', 'U', 'F', '2', 0, 0};
        check(huffman::compress({}) == empty, "empty archive header");
        check(huffman::decompress(empty).empty(), "empty archive decoded to data");

        const Bytes text = {'B', 'A', 'N', 'A', 'N', 'A'};
        const Bytes banana = {'H', 'U', 'F', '2', 3, 0,
                              'A', 3, 0, 0, 0, 'B', 1, 0, 0, 0, 'N', 2, 0, 0, 0,
                              0b10011011, 0};
        check(huffman::compress(text) == banana, "unexpected packed bits for BANANA");
        check(huffman::decompress(banana) == text, "could not decode BANANA");

        Bytes binary(256);
        std::iota(binary.begin(), binary.end(), 0);
        const auto uniform = huffman::compress(binary);
        check(huffman::decompress(uniform) == binary, "binary round trip");
        check(huffman::maxArchiveSize == std::uint64_t{UINT32_MAX} + uniform.size() - binary.size(),
              "archive limit must include the full frequency table");

        const Bytes repeated(4097, 0xff);
        const auto packed = huffman::compress(repeated);
        check(packed.size() == 11 + 513, "expected one bit per repeated byte");
        check(huffman::decompress(packed) == repeated, "single-symbol round trip");

        for (std::size_t n = 0; n < banana.size(); ++n) {
            reject(Bytes(banana.begin(), banana.begin() + n), "accepted truncated archive");
        }
        reject({'H', 'U', 'F', '1', 0, 0, 0, 0, 0, 0}, "accepted legacy archive");
        reject({'H', 'U', 'F', '1', 0, 0}, "accepted wrong format version");
        reject({'B', 'A', 'D', '!', 0, 0}, "accepted wrong file type");
        reject({'H', 'U', 'F', '2', 1, 0, 'a', 0, 0, 0, 0}, "accepted zero count");
        Bytes damaged = banana;
        damaged[11] = 'A';
        reject(damaged, "accepted duplicate symbol");
        damaged = banana;
        damaged[21] = 0;
        reject(damaged, "accepted incorrect byte counts");
        damaged = banana;
        damaged.back() = 1;
        reject(damaged, "accepted nonzero padding");
        damaged = packed;
        damaged[11] = 128;
        reject(damaged, "accepted invalid single-symbol code");
        damaged = empty;
        damaged.push_back(0);
        reject(damaged, "accepted trailing data");

        std::cout << "Huffman tests passed" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
