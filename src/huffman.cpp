#include "huffman.h"
#include "secure_bytes.h"

#include <array>
#include <functional>
#include <queue>
#include <stdexcept>
#include <string>
#include <utility>

namespace huffman {
namespace {
using Counts = std::array<std::uint32_t, 256>;
using Codes = std::array<std::string, 256>;

struct Node {
    int symbol;
    int left = -1;
    int right = -1;
};

using Tree = std::vector<Node>;

Tree buildTree(const Counts& counts) {
    using Entry = std::pair<std::uint64_t, int>;
    std::priority_queue<Entry, std::vector<Entry>, std::greater<Entry>> queue;
    Tree tree;
    for (int symbol = 0; symbol < 256; ++symbol) {
        if (counts[symbol]) {
            queue.emplace(counts[symbol], tree.size());
            tree.push_back({symbol});
        }
    }
    while (queue.size() > 1) {
        auto [a, left] = queue.top();
        queue.pop();
        auto [b, right] = queue.top();
        queue.pop();
        queue.emplace(a + b, tree.size());
        tree.push_back({-1, left, right});
    }
    return tree;
}

void buildCodes(const Tree& tree, int index, const std::string& prefix, Codes& codes) {
    const Node& node = tree[index];
    if (node.symbol >= 0) {
        codes[node.symbol] = prefix.empty() ? "0" : prefix;
        return;
    }
    buildCodes(tree, node.left, prefix + '0', codes);
    buildCodes(tree, node.right, prefix + '1', codes);
}
}

Bytes compress(const Bytes& input) {
    if (input.size() > maxInputSize) {
        throw std::runtime_error("Input too large");
    }
    Counts counts{};
    for (auto byte : input) {
        ++counts[byte];
    }

    Bytes archive = {'H', 'U', 'F', '2', 0, 0};
    int symbols = 0;
    for (int symbol = 0; symbol < 256; ++symbol) {
        if (!counts[symbol]) {
            continue;
        }
        ++symbols;
        archive.push_back(symbol);
        for (int shift = 0; shift < 32; shift += 8) {
            archive.push_back(counts[symbol] >> shift);
        }
    }
    archive[4] = symbols & 255;
    archive[5] = symbols >> 8;
    if (input.empty()) {
        return archive;
    }

    const Tree tree = buildTree(counts);
    Codes codes;
    buildCodes(tree, static_cast<int>(tree.size()) - 1, "", codes);
    int used = 0;
    for (auto byte : input) {
        for (char bit : codes[byte]) {
            if (used == 0) {
                archive.push_back(0);
            }
            archive.back() |= (bit - '0') << (7 - used);
            used = (used + 1) % 8;
        }
    }
    return archive;
}

Bytes decompress(const Bytes& archive) {
    if (archive.size() < 6 || std::string(archive.begin(), archive.begin() + 4) != "HUF2") {
        throw std::runtime_error("Invalid Huffman header");
    }
    const int symbols = archive[4] | (archive[5] << 8);
    std::size_t pos = 6;
    if (symbols > 256 || archive.size() < pos + 5 * symbols) {
        throw std::runtime_error("Invalid frequency table");
    }
    Counts counts{};
    std::uint64_t remaining = 0;
    for (int i = 0; i < symbols; ++i) {
        const auto symbol = archive[pos++];
        std::uint32_t count = 0;
        for (int shift = 0; shift < 32; shift += 8) {
            count |= std::uint32_t(archive[pos++]) << shift;
        }
        if (count == 0 || counts[symbol] != 0) {
            throw std::runtime_error("Invalid symbol frequency");
        }
        counts[symbol] = count;
        remaining += count;
    }
    if (remaining > maxInputSize ||
        (remaining + 7) / 8 > archive.size() - pos) {
        throw std::runtime_error("Invalid Huffman data size");
    }

    const Tree tree = buildTree(counts);
    Bytes output;
    DecodeFailureWiper failureWiper{output};
    const int root = static_cast<int>(tree.size()) - 1;
    int index = root;
    int bits = 0;
    while (remaining) {
        if (pos == archive.size()) {
            throw std::runtime_error("Truncated Huffman data");
        }
        const bool bit = (archive[pos] >> (7 - bits)) & 1;
        if (++bits == 8) {
            bits = 0;
            ++pos;
        }
        if (tree.size() > 1) {
            index = bit ? tree[index].right : tree[index].left;
        } else if (bit) {
            throw std::runtime_error("Invalid single-symbol code");
        }
        const int symbol = tree[index].symbol;
        if (symbol < 0) {
            continue;
        }
        if (!counts[symbol]) {
            throw std::runtime_error("Data does not match frequency table");
        }
        --counts[symbol];
        output.push_back(symbol);
        --remaining;
        index = root;
    }
    if (bits) {
        const int paddingMask = (1 << (8 - bits)) - 1;
        if (archive[pos] & paddingMask) {
            throw std::runtime_error("Invalid padding bits");
        }
        ++pos;
    }
    if (pos != archive.size()) {
        throw std::runtime_error("Unexpected trailing data");
    }
    failureWiper.complete = true;
    return output;
}
}
