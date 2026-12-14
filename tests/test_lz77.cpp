#include "lz77.h"

#include <iostream>
#include <random>
#include <stdexcept>

using lz77::Bytes;

void check(bool passed, const char* message) {
    if (!passed) {
        throw std::runtime_error(message);
    }
}

void reject(const Bytes& archive, const char* message) {
    try {
        lz77::decompress(archive);
    } catch (const std::runtime_error&) {
        return;
    }
    throw std::runtime_error(message);
}

struct Token {
    std::size_t start;
    std::uint8_t tag;
    std::uint64_t distance;
    std::size_t length;
};

Token tokenAt(const Bytes& archive, std::size_t outputOffset) {
    std::size_t input = 8;
    std::size_t output = 0;
    while (input < archive.size()) {
        const auto tag = archive[input++];
        if (tag == 0) {
            check(input < archive.size(), "truncated literal in compressor output");
            const Token token{output, tag, 0, 1};
            if (outputOffset < output + 1) {
                return token;
            }
            ++input;
            ++output;
        } else if (tag == 1) {
            check(archive.size() - input >= 3, "truncated match in compressor output");
            const auto distance = archive[input] | (std::uint64_t(archive[input + 1]) << 8);
            const auto length = archive[input + 2];
            const Token token{output, tag, distance, length};
            if (outputOffset < output + length) {
                return token;
            }
            input += 3;
            output += length;
        } else {
            throw std::runtime_error("bad token in compressor output");
        }
    }
    throw std::runtime_error("offset missing from compressor output");
}

Bytes boundaryInput(std::size_t offset) {
    Bytes input{'A', 'B', 'C'};
    input.insert(input.end(), offset - input.size(), 'Z');
    input.insert(input.end(), {'A', 'B', 'C'});
    return input;
}

int main() {
    try {
        const Bytes empty{'L', 'Z', '0', '1', 0, 0, 0, 0};
        check(lz77::compress({}) == empty, "empty archive header");
        check(lz77::decompress(empty).empty(), "empty archive decoded to data");

        const Bytes overlap{'A', 'B', 'A', 'B', 'A', 'B', 'A'};
        const Bytes expected{'L', 'Z', '0', '1', 7, 0, 0, 0,
                             0, 'A', 0, 'B', 1, 2, 0, 5};
        check(lz77::compress(overlap) == expected, "unexpected overlapping match");
        check(lz77::decompress(expected) == overlap, "could not decode overlapping match");

        Bytes binary;
        for (unsigned i = 0; i < 256; ++i) {
            binary.push_back(static_cast<std::uint8_t>(i));
        }
        for (const auto& input : {Bytes{}, Bytes(4097, 0xff), overlap, binary}) {
            check(lz77::decompress(lz77::compress(input)) == input, "round trip failed");
        }
        const auto maximumMatch = lz77::compress(Bytes(256, 'A'));
        const auto longest = tokenAt(maximumMatch, 1);
        check(longest.tag == 1 && longest.distance == 1 && longest.length == 255,
              "maximum match length was not encoded");

        const Bytes ties{'A', 'B', 'C', 'X', 'A', 'B', 'C', 'Y', 'A', 'B', 'C'};
        const auto tied = tokenAt(lz77::compress(ties), 8);
        check(tied.tag == 1 && tied.distance == 4 && tied.length == 3,
              "match tie must choose the nearest candidate");
        const Bytes insideMatch{'A', 'B', 'C', 'A', 'B', 'C', 'X', 'B', 'C', 'X'};
        const auto chained = tokenAt(lz77::compress(insideMatch), 7);
        check(chained.start == 7 && chained.tag == 1 && chained.distance == 3 && chained.length == 3,
              "bytes consumed inside a match were not indexed");

        const auto atWindow = lz77::compress(boundaryInput(lz77::windowSize));
        const auto accepted = tokenAt(atWindow, lz77::windowSize);
        check(accepted.tag == 1 && accepted.distance == lz77::windowSize && accepted.length == 3,
              "window boundary match was rejected");
        const auto pastWindow = lz77::compress(boundaryInput(lz77::windowSize + 1));
        check(tokenAt(pastWindow, lz77::windowSize + 1).tag == 0,
              "stale match outside the window was used");
        check(lz77::decompress(atWindow) == boundaryInput(lz77::windowSize),
              "could not restore a window-boundary match");
        check(lz77::decompress(pastWindow) == boundaryInput(lz77::windowSize + 1),
              "could not restore data past the window boundary");

        Bytes crowded{'A', 'B', 'C'};
        for (unsigned i = 1; i <= 31; ++i) {
            crowded.insert(crowded.end(), {'A', static_cast<std::uint8_t>(i), 'D'});
        }
        Bytes finalCandidate = crowded;
        finalCandidate.insert(finalCandidate.end(), {'A', 'B', 'C'});
        const auto withinCandidateLimit = tokenAt(lz77::compress(finalCandidate), crowded.size());
        check(withinCandidateLimit.start == crowded.size() && withinCandidateLimit.tag == 1 &&
              withinCandidateLimit.distance == crowded.size() && withinCandidateLimit.length == 3,
              "last candidate within the search limit was missed");
        crowded.insert(crowded.end(), {'A', 32, 'D'});
        const auto target = crowded.size();
        crowded.insert(crowded.end(), {'A', 'B', 'C'});
        const auto beyondCandidateLimit = lz77::compress(crowded);
        check(tokenAt(beyondCandidateLimit, target).tag == 0,
              "match search exceeded its candidate limit");

        std::mt19937 random(1729);
        for (std::size_t size : {0, 1, 2, 3, 254, 255, 256, 4095, 4096, 4097, 8192, 12345}) {
            for (unsigned alphabet : {8, 256}) {
                Bytes input(size);
                for (auto& byte : input) {
                    byte = static_cast<std::uint8_t>(random() % alphabet);
                }
                check(lz77::decompress(lz77::compress(input)) == input, "varied round trip failed");
            }
        }

        for (std::size_t n = 0; n < expected.size(); ++n) {
            reject(Bytes(expected.begin(), expected.begin() + n), "accepted truncated archive");
        }
        reject({'B', 'A', 'D', '!', 0, 0, 0, 0}, "accepted wrong format");
        reject({'L', 'Z', '0', '1', 1, 0, 0, 0, 0}, "accepted truncated literal");
        reject({'L', 'Z', '0', '1', 2, 0, 0, 0, 0, 'A', 2, 0}, "accepted unknown tag");
        reject({'L', 'Z', '0', '1', 3, 0, 0, 0, 1, 0, 0, 3}, "accepted zero distance");
        reject({'L', 'Z', '0', '1', 4, 0, 0, 0, 0, 'A', 1, 2, 0, 3},
               "accepted distance beyond available output");
        reject({'L', 'Z', '0', '1', 4, 0, 0, 0, 0, 'A', 1, 1, 0, 2},
               "accepted short match");
        reject({'L', 'Z', '0', '1', 10, 0, 0, 0,
                0, 'A', 0, 'B', 1, 2, 0, 8, 0, 'C'},
               "accepted a complete output followed by a trailing token");
        reject({'L', 'Z', '0', '1', 3, 0, 0, 0, 0, 'A', 1, 1, 0, 4},
               "accepted a match past the declared output size");
        reject({'L', 'Z', '0', '1', 4, 0, 0, 0, 0, 'A'},
               "accepted a stream shorter than its declared output size");
        reject({'L', 'Z', '0', '1', 0xff, 0xff, 0xff, 0xff},
               "reserved output for a header without enough tokens");
        reject({'L', 'Z', '0', '1', 4, 0, 0, 0, 0, 'A', 1, 1, 0},
               "accepted a truncated match");
        Bytes distant{'L', 'Z', '0', '1', 4, 0x10, 0, 0};
        for (std::size_t i = 0; i < lz77::windowSize + 1; ++i) {
            distant.insert(distant.end(), {0, 'A'});
        }
        distant.insert(distant.end(), {1, 1, 0x10, 3});
        reject(distant, "accepted a distance beyond the window");

        std::cout << "LZ77 tests passed" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
