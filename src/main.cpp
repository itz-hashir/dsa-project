#include "huffman.h"
#include "integrity.h"
#include "lz77.h"
#include "scan.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

using huffman::Bytes;

Bytes readFile(const char* path, std::uint64_t limit) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const std::streamoff size = file.tellg();
    if (size < 0) {
        throw std::runtime_error("Cannot open input file");
    }
    const auto length = static_cast<std::uint64_t>(size);
    if (length > limit || length > Bytes{}.max_size()) {
        throw std::runtime_error("Input too large");
    }
    Bytes data(size);
    file.seekg(0);
    if (size && !file.read(reinterpret_cast<char*>(data.data()), size)) {
        throw std::runtime_error("Cannot read input file");
    }
    return data;
}

void writeFile(const char* path, const Bytes& data) {
    std::FILE* file = std::fopen(path, "wbx");
    if (!file) {
        throw std::runtime_error("Cannot create output file. Choose a new filename.");
    }
    const bool written = data.empty() || std::fwrite(data.data(), 1, data.size(), file) == data.size();
    if (std::fclose(file) != 0 || !written) {
        std::remove(path);
        throw std::runtime_error("Cannot write output file");
    }
}

Bytes readArchive(const char* path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const std::streamoff size = file.tellg();
    if (size < 4) {
        throw std::runtime_error("Invalid archive header");
    }
    const auto length = static_cast<std::uint64_t>(size);
    file.seekg(0);
    char magic[4];
    if (!file.read(magic, sizeof(magic))) {
        throw std::runtime_error("Cannot read archive header");
    }
    std::uint64_t limit = 0;
    const std::string format(magic, sizeof(magic));
    if (format == "HUF2") {
        limit = huffman::maxArchiveSize;
    } else if (format == "LZ01") {
        limit = lz77::maxArchiveSize;
    } else if (format == "CHK1") {
        limit = lz77::maxArchiveSize + integrity::headerSize;
    } else {
        throw std::runtime_error("Unsupported archive format");
    }
    if (length > limit || length > Bytes{}.max_size()) {
        throw std::runtime_error("Input too large");
    }
    Bytes data(size);
    file.seekg(0);
    if (size && !file.read(reinterpret_cast<char*>(data.data()), size)) {
        throw std::runtime_error("Cannot read archive");
    }
    return data;
}

enum class RestoreAction { CompareDigest, Decode };

class RestoreActionStack {
public:
    void push(RestoreAction action) {
        if (size_ == actions_.size()) {
            throw std::runtime_error("Restore action limit exceeded");
        }
        actions_[size_++] = action;
    }

    bool empty() const { return size_ == 0; }

    RestoreAction pop() {
        if (empty()) {
            throw std::runtime_error("Restore action stack is empty");
        }
        return actions_[--size_];
    }

private:
    std::array<RestoreAction, 3> actions_{};
    std::size_t size_ = 0;
};

struct RestoreResult {
    Bytes bytes;
    bool verified = false;
};

bool hasMagic(const Bytes& data, const char* magic) {
    return data.size() >= 4 && data[0] == magic[0] && data[1] == magic[1] &&
           data[2] == magic[2] && data[3] == magic[3];
}

RestoreResult restoreArchive(Bytes archive) {
    RestoreActionStack actions;
    if (integrity::hasMagic(archive)) {
        actions.push(RestoreAction::CompareDigest);
        actions.push(RestoreAction::Decode);
    } else if (hasMagic(archive, "HUF2") || hasMagic(archive, "LZ01")) {
        actions.push(RestoreAction::Decode);
    } else {
        throw std::runtime_error("Unsupported archive format");
    }

    integrity::Digest expected{};
    bool hasDigest = false;
    RestoreResult result;
    while (!actions.empty()) {
        switch (actions.pop()) {
        case RestoreAction::Decode:
            if (integrity::hasMagic(archive)) {
                if (!integrity::unwrap(archive, expected)) {
                    throw std::runtime_error("Invalid CHK1 header");
                }
                hasDigest = true;
                if (integrity::hasMagic(archive)) {
                    throw std::runtime_error("Unexpected nested CHK1 layer");
                }
            }
            if (hasMagic(archive, "HUF2")) {
                result.bytes = huffman::decompress(archive);
            } else if (hasMagic(archive, "LZ01")) {
                result.bytes = lz77::decompress(archive);
            } else {
                throw std::runtime_error("Expected one codec archive");
            }
            break;
        case RestoreAction::CompareDigest:
            if (!hasDigest || !integrity::matches(expected, result.bytes)) {
                throw std::runtime_error("SHA-256 integrity check failed");
            }
            result.verified = true;
            break;
        }
    }
    return result;
}

void printMetrics(const char* name, std::size_t inputSize, std::size_t archiveSize,
                  double compressionSeconds, double decompressionSeconds) {
    std::cout << name << ": " << archiveSize << " bytes, ratio ";
    if (inputSize == 0) {
        std::cout << "n/a";
    } else {
        std::cout << std::fixed << std::setprecision(2)
                  << (100.0 * archiveSize / inputSize) << '%';
    }
    const auto printSpeed = [inputSize](double seconds) {
        if (inputSize == 0 || seconds <= 0) {
            std::cout << "n/a";
            return;
        }
        const double mib = inputSize / (1024.0 * 1024.0);
        std::cout << std::fixed << std::setprecision(2) << (mib / seconds) << " MiB/s";
    };
    std::cout << ", compress ";
    printSpeed(compressionSeconds);
    std::cout << ", decompress ";
    printSpeed(decompressionSeconds);
    std::cout << std::endl;
}

template <typename Compressor, typename Decompressor>
void compareCodec(const char* name, const Bytes& input, Compressor compress, Decompressor decompress) {
    const auto compressionStart = std::chrono::steady_clock::now();
    const Bytes archive = compress(input);
    const auto compressionEnd = std::chrono::steady_clock::now();
    const auto decompressionStart = std::chrono::steady_clock::now();
    const Bytes restored = decompress(archive);
    const auto decompressionEnd = std::chrono::steady_clock::now();
    if (restored != input) {
        throw std::runtime_error(std::string(name) + " verification failed");
    }
    const double compressionSeconds =
        std::chrono::duration<double>(compressionEnd - compressionStart).count();
    const double decompressionSeconds =
        std::chrono::duration<double>(decompressionEnd - decompressionStart).count();
    printMetrics(name, input.size(), archive.size(), compressionSeconds, decompressionSeconds);
}

void compareFile(const char* path) {
    const Bytes input = readFile(path, huffman::maxInputSize);
    compareCodec("Huffman", input, huffman::compress, huffman::decompress);
    compareCodec("LZ77", input, lz77::compress, lz77::decompress);
}

int main(int argc, char* argv[]) {
    const std::string command = argc > 1 ? argv[1] : "";
    bool lz77Compression = false;
    std::array<const char*, 2> compressPaths{};
    std::size_t compressPathCount = 0;
    bool compressArgumentsValid = true;
    if (command == "compress") {
        for (int i = 2; i < argc; ++i) {
            const std::string argument(argv[i]);
            if (argument == "--lz77" && !lz77Compression) {
                lz77Compression = true;
            } else if (argument.rfind("--", 0) == 0 || compressPathCount == compressPaths.size()) {
                compressArgumentsValid = false;
                break;
            } else {
                compressPaths[compressPathCount++] = argv[i];
            }
        }
    }
    if ((command == "scan" && argc != 3) ||
        (command == "compare" && argc != 3) ||
        (command == "verify" && argc != 3) ||
        (command == "compress" && (!compressArgumentsValid || compressPathCount != 2)) ||
        (command == "decompress" && argc != 4) ||
        (command != "compress" && command != "decompress" && command != "verify" &&
         command != "compare" && command != "scan")) {
        std::cerr << "Usage: dsa compress [--lz77] INPUT OUTPUT | decompress INPUT OUTPUT | verify INPUT | compare INPUT | scan INPUT.zip" << std::endl;
        return 2;
    }
    try {
        if (command == "compare") {
            compareFile(argv[2]);
            return 0;
        }
        if (command == "scan") {
            std::cout << zipscan::formatReport(zipscan::inspectFile(argv[2]));
            return 0;
        }
        if (command == "compress") {
            Bytes original = readFile(compressPaths[0], huffman::maxInputSize);
            const std::size_t originalSize = original.size();
            Bytes encoded = lz77Compression ? lz77::compress(original) : huffman::compress(original);
            Bytes checked = integrity::wrap(std::move(original), std::move(encoded));
            writeFile(compressPaths[1], checked);
            std::cout << originalSize << " bytes -> " << checked.size() << " bytes" << std::endl;
            return 0;
        }
        if (command == "verify") {
            RestoreResult restored = restoreArchive(readArchive(argv[2]));
            if (!restored.verified) {
                throw std::runtime_error("Archive has no stored digest; integrity is unverified");
            }
            std::cout << "SHA-256 integrity check passed" << std::endl;
            return 0;
        }
        Bytes input = readArchive(argv[2]);
        const std::size_t archiveSize = input.size();
        RestoreResult restored = restoreArchive(std::move(input));
        writeFile(argv[3], restored.bytes);
        std::cout << archiveSize << " bytes -> " << restored.bytes.size() << " bytes";
        std::cout << (restored.verified ? ", SHA-256 verified" : ", no stored digest") << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
