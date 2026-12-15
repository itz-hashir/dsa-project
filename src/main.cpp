#include "huffman.h"
#include "lz77.h"
#include "scan.h"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>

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
    if (std::string(magic, sizeof(magic)) == "HUF2") {
        limit = huffman::maxArchiveSize;
    } else if (std::string(magic, sizeof(magic)) == "LZ01") {
        limit = lz77::maxArchiveSize;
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
    const bool lz77Flag = command == "compress" && argc > 2 &&
                          std::string(argv[2]) == "--lz77";
    const bool lz77Compression = lz77Flag && argc == 5;
    if ((command == "scan" && argc != 3) ||
        (command == "compare" && argc != 3) ||
        (command == "compress" &&
         ((lz77Flag && !lz77Compression) || (!lz77Flag && argc != 4))) ||
        (command == "decompress" && argc != 4) ||
        (command != "compress" && command != "decompress" && command != "compare" && command != "scan")) {
        std::cerr << "Usage: dsa compress INPUT OUTPUT | compress --lz77 INPUT OUTPUT | decompress INPUT OUTPUT | compare INPUT | scan INPUT.zip" << std::endl;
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
        const bool compressing = command == "compress";
        const char* inputPath = lz77Compression ? argv[3] : argv[2];
        const char* outputPath = lz77Compression ? argv[4] : argv[3];
        const Bytes input = compressing
            ? readFile(inputPath, huffman::maxInputSize)
            : readArchive(inputPath);
        Bytes output;
        if (compressing) {
            output = lz77Compression ? lz77::compress(input) : huffman::compress(input);
        } else if (input.size() >= 4 && input[0] == 'H' && input[1] == 'U' &&
                   input[2] == 'F' && input[3] == '2') {
            output = huffman::decompress(input);
        } else if (input.size() >= 4 && input[0] == 'L' && input[1] == 'Z' &&
                   input[2] == '0' && input[3] == '1') {
            output = lz77::decompress(input);
        } else {
            throw std::runtime_error("Unsupported archive format");
        }
        writeFile(outputPath, output);
        std::cout << input.size() << " bytes -> " << output.size() << " bytes" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
