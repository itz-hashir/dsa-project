#include "huffman.h"
#include "integrity.h"
#include "lz77.h"
#include "protection.h"

#include <array>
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

template <typename Action>
void rejects(Action action, const std::string& message) {
    try {
        action();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error(message);
}

void roundTrip(const huffman::Bytes& original, huffman::Bytes codecArchive,
               const std::string& label) {
    const auto checked = integrity::wrap(original, std::move(codecArchive));
    const std::string password = "project-test-password";
    const auto protectedArchive = protection::encrypt(checked, password);
    require(protection::hasMagic(protectedArchive), label + " GCM1 magic missing");
    require(protectedArchive.size() == protection::headerSize + checked.size() + protection::tagSize,
            label + " GCM1 field lengths are wrong");
    require(protectedArchive[4] == 1 && protectedArchive[5] == 1,
            label + " GCM1 version or KDF id is wrong");
    require(protection::decrypt(protectedArchive, password) == checked,
            label + " authenticated payload changed");

    const auto freshArchive = protection::encrypt(checked, password);
    require(freshArchive != protectedArchive, label + " reused salt and nonce");

    rejects([&] { protection::decrypt(protectedArchive, "wrong-password"); },
            label + " wrong password accepted");

    auto changedCiphertext = protectedArchive;
    changedCiphertext[protection::headerSize] ^= 1;
    rejects([&] { protection::decrypt(changedCiphertext, password); },
            label + " changed ciphertext accepted");

    auto changedTag = protectedArchive;
    changedTag.back() ^= 1;
    rejects([&] { protection::decrypt(changedTag, password); },
            label + " changed tag accepted");

    auto changedHeader = protectedArchive;
    changedHeader[22] ^= 1;
    rejects([&] { protection::decrypt(changedHeader, password); },
            label + " changed authenticated nonce accepted");

    auto changedSalt = protectedArchive;
    changedSalt[6] ^= 1;
    rejects([&] { protection::decrypt(changedSalt, password); },
            label + " changed salt accepted");

    auto truncated = protectedArchive;
    truncated.pop_back();
    rejects([&] { protection::decrypt(truncated, password); },
            label + " truncated protected archive accepted");

    auto trailing = protectedArchive;
    trailing.push_back(0);
    rejects([&] { protection::decrypt(trailing, password); },
            label + " trailing protected data accepted");
}
}

int main() {
    try {
        const auto original = bytes("ABABABA");
        roundTrip(original, huffman::compress(original), "Huffman");
        roundTrip(original, lz77::compress(original), "LZ77");

        const auto checked = integrity::wrap(original, huffman::compress(original));
        rejects([&] { protection::encrypt(huffman::compress(original), "pw"); },
                "raw codec archive accepted without CHK1");
        const auto nestedChecked = integrity::wrap(original, checked);
        rejects([&] { protection::encrypt(nestedChecked, "pw"); },
                "nested CHK1 accepted inside protected archive");
        const auto protectedChecked = protection::encrypt(checked, "pw");
        const auto nestedProtected = integrity::wrap(original, protectedChecked);
        rejects([&] { protection::encrypt(nestedProtected, "pw"); },
                "nested GCM1 accepted inside protected archive");
        rejects([&] { protection::encrypt(checked, ""); }, "empty password accepted");
        rejects([&] { protection::encrypt(checked, std::string(protection::maxPasswordSize + 1, 'x')); },
                "overlong password accepted");

        std::array<std::uint8_t, protection::headerSize> oversizedHeader{};
        oversizedHeader[0] = 'G'; oversizedHeader[1] = 'C';
        oversizedHeader[2] = 'M'; oversizedHeader[3] = '1';
        oversizedHeader[4] = 1; oversizedHeader[5] = 1;
        const std::uint64_t tooLarge = protection::maxPayloadSize + 1;
        for (unsigned int i = 0; i < 8; ++i) {
            oversizedHeader[34 + i] = static_cast<std::uint8_t>(tooLarge >> (i * 8));
        }
        require(!protection::validateHeader(oversizedHeader.data(), oversizedHeader.size(),
                                            protection::headerSize + tooLarge + protection::tagSize),
                "oversized protected payload passed preflight");
        std::cout << "Protection tests passed" << std::endl;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
