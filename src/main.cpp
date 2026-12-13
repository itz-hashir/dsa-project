#include "huffman.h"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

using huffman::Bytes;

Bytes readFile(const char* path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const std::streamoff size = file.tellg();
    if (size < 0) {
        throw std::runtime_error("Cannot open input file");
    }
    if (size > std::numeric_limits<std::uint32_t>::max()) {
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

int main(int argc, char* argv[]) {
    const std::string command = argc > 1 ? argv[1] : "";
    if (argc != 4 || (command != "compress" && command != "decompress")) {
        std::cerr << "Usage: dsa compress|decompress INPUT OUTPUT" << std::endl;
        return 2;
    }
    try {
        const Bytes input = readFile(argv[2]);
        const Bytes output = command == "compress" ? huffman::compress(input)
                                                    : huffman::decompress(input);
        writeFile(argv[3], output);
        std::cout << input.size() << " bytes -> " << output.size() << " bytes" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
