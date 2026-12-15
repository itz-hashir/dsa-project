#include "lz77.h"
#include "secure_bytes.h"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>

namespace lz77 {
namespace {
constexpr std::uint64_t noPosition = std::numeric_limits<std::uint64_t>::max();
constexpr std::size_t maxCandidates = 32;
constexpr std::size_t minMatchLength = 3;
constexpr std::size_t maxMatchLength = 255;

void append32(Bytes& bytes, std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        bytes.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

std::uint32_t read32(const Bytes& bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        value |= std::uint32_t(bytes[offset++]) << shift;
    }
    return value;
}
}

Bytes compress(const Bytes& input) {
    if (input.size() > maxInputSize) {
        throw std::runtime_error("Input too large");
    }

    Bytes archive{'L', 'Z', '0', '1'};
    append32(archive, static_cast<std::uint32_t>(input.size()));

    std::array<std::uint64_t, 256> heads;
    heads.fill(noPosition);
    std::array<std::uint64_t, windowSize> previous;
    previous.fill(noPosition);

    const auto insert = [&](std::uint64_t position) {
        const auto byte = input[static_cast<std::size_t>(position)];
        previous[position % windowSize] = heads[byte];
        heads[byte] = position;
    };

    std::size_t position = 0;
    while (position < input.size()) {
        std::size_t bestLength = 0;
        std::uint64_t bestDistance = 0;
        std::size_t candidates = 0;
        std::uint64_t candidate = heads[input[position]];
        const auto limit = std::min(maxMatchLength, input.size() - position);

        while (candidate != noPosition && candidates < maxCandidates) {
            if (candidate >= position || position - candidate > windowSize) {
                break;
            }
            ++candidates;
            std::size_t length = 0;
            while (length < limit && input[candidate + length] == input[position + length]) {
                ++length;
            }
            if (length > bestLength) {
                bestLength = length;
                bestDistance = position - candidate;
            }
            candidate = previous[candidate % windowSize];
        }

        if (bestLength >= minMatchLength) {
            archive.push_back(1);
            archive.push_back(static_cast<std::uint8_t>(bestDistance));
            archive.push_back(static_cast<std::uint8_t>(bestDistance >> 8));
            archive.push_back(static_cast<std::uint8_t>(bestLength));
            for (std::size_t i = 0; i < bestLength; ++i) {
                insert(position + i);
            }
            position += bestLength;
        } else {
            archive.push_back(0);
            archive.push_back(input[position]);
            insert(position);
            ++position;
        }
    }
    return archive;
}

Bytes decompress(const Bytes& archive) {
    if (archive.size() < 8 || archive[0] != 'L' || archive[1] != 'Z' ||
        archive[2] != '0' || archive[3] != '1') {
        throw std::runtime_error("Invalid LZ77 header");
    }
    const auto outputSize = read32(archive, 4);
    if (outputSize > maxInputSize || archive.size() > maxArchiveSize) {
        throw std::runtime_error("Invalid LZ77 data size");
    }
    const std::uint64_t payloadSize = archive.size() - 8;
    const std::uint64_t possibleOutput = (payloadSize / 4) * std::uint64_t(maxMatchLength) +
                                         (payloadSize % 4 >= 2 ? 1 : 0);
    if (outputSize > possibleOutput || archive.size() > 8 + 2 * std::uint64_t(outputSize)) {
        throw std::runtime_error("Invalid LZ77 data size");
    }

    Bytes output;
    DecodeFailureWiper failureWiper{output};
    output.reserve(std::min<std::size_t>(outputSize, static_cast<std::size_t>(payloadSize)));
    std::size_t position = 8;
    while (output.size() < outputSize) {
        if (position == archive.size()) {
            throw std::runtime_error("Truncated LZ77 data");
        }
        const auto tag = archive[position++];
        if (tag == 0) {
            if (position == archive.size()) {
                throw std::runtime_error("Truncated LZ77 literal");
            }
            output.push_back(archive[position++]);
        } else if (tag == 1) {
            if (archive.size() - position < 3) {
                throw std::runtime_error("Truncated LZ77 match");
            }
            const std::uint64_t distance = archive[position] | (std::uint64_t(archive[position + 1]) << 8);
            const std::size_t length = archive[position + 2];
            position += 3;
            if (distance == 0 || distance > windowSize || distance > output.size() ||
                length < minMatchLength || length > outputSize - output.size()) {
                throw std::runtime_error("Invalid LZ77 match");
            }
            for (std::size_t i = 0; i < length; ++i) {
                output.push_back(output[output.size() - static_cast<std::size_t>(distance)]);
            }
        } else {
            throw std::runtime_error("Unknown LZ77 token");
        }
    }
    if (position != archive.size()) {
        throw std::runtime_error("Unexpected trailing data");
    }
    failureWiper.complete = true;
    return output;
}
}
