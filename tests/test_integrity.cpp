#include "integrity.h"
#include "huffman.h"
#include "lz77.h"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

huffman::Bytes bytes(const char* text) {
    return huffman::Bytes(text, text + std::char_traits<char>::length(text));
}
}

int main() {
    try {
        const auto ab = bytes("AB");
        const auto ba = bytes("BA");
        const auto digestAb = integrity::sha256(ab);
        const auto digestBa = integrity::sha256(ba);
        require(digestAb[0] == 0x38 && digestAb[1] == 0x16 &&
                digestAb[2] == 0x4f && digestAb[3] == 0xbd,
                "AB SHA-256 vector mismatch");
        require(digestBa[0] == 0x29 && digestBa[1] == 0x6d &&
                digestBa[2] == 0x71 && digestBa[3] == 0xa7,
                "BA SHA-256 vector mismatch");
        require(digestAb != digestBa, "equal byte counts must not hide byte order changes");
        require(integrity::matches(digestAb, ab), "correct digest rejected");
        require(!integrity::matches(digestAb, ba), "changed input accepted");
        require(integrity::sha256({}).size() == 32, "empty input digest has wrong size");

        const auto archive = huffman::compress(ab);
        auto checked = integrity::wrap(ab, archive);
        require(integrity::hasMagic(checked), "CHK1 magic missing");
        require(checked.size() == integrity::headerSize + archive.size(),
                "CHK1 field lengths are wrong");
        integrity::Digest stored{};
        require(integrity::unwrap(checked, stored), "CHK1 header rejected");
        require(stored == digestAb, "CHK1 digest bytes changed");
        require(checked == archive, "CHK1 payload bytes changed");
        require(!integrity::unwrap(checked, stored), "raw codec archive accepted as CHK1");

        auto truncated = bytes("CHK1");
        require(!integrity::unwrap(truncated, stored), "truncated CHK1 accepted");
        auto changed = integrity::wrap(ab, lz77::compress(ab));
        changed[4] ^= 1;
        require(integrity::unwrap(changed, stored), "changed digest header rejected too early");
        require(!integrity::matches(stored, ab), "tampered digest accepted");
        std::cout << "Integrity tests passed" << std::endl;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
