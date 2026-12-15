#include "scan.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

struct FixtureEntry {
    std::string name;
    std::uint32_t attributes = 0;
    std::uint16_t flags = 0;
    std::uint16_t method = 0;
    std::string payload = "x";
};

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

bool hasWarning(const zipscan::Report& report, const std::string& code) {
    return std::any_of(report.warnings.begin(), report.warnings.end(),
                       [&](const zipscan::Warning& warning) { return warning.code == code; });
}

std::size_t suffixCount(const zipscan::Report& report, const std::string& suffix) {
    for (const auto& item : report.suffixCounts) {
        if (item.first == suffix) return item.second;
    }
    return 0;
}

void put16(std::vector<unsigned char>& data, std::uint16_t value) {
    data.push_back(static_cast<unsigned char>(value));
    data.push_back(static_cast<unsigned char>(value >> 8));
}

void put32(std::vector<unsigned char>& data, std::uint32_t value) {
    put16(data, static_cast<std::uint16_t>(value));
    put16(data, static_cast<std::uint16_t>(value >> 16));
}

std::vector<unsigned char> makeZip(const std::vector<FixtureEntry>& entries) {
    struct CentralEntry {
        FixtureEntry entry;
        std::uint32_t offset;
    };
    std::vector<unsigned char> bytes;
    std::vector<CentralEntry> central;
    for (const auto& entry : entries) {
        const auto offset = static_cast<std::uint32_t>(bytes.size());
        const auto nameLength = static_cast<std::uint16_t>(entry.name.size());
        const auto payloadSize = static_cast<std::uint32_t>(entry.payload.size());
        put32(bytes, 0x04034b50U);
        put16(bytes, 20);
        put16(bytes, entry.flags);
        put16(bytes, entry.method);
        put16(bytes, 0);
        put16(bytes, 0);
        put32(bytes, 0);
        put32(bytes, payloadSize);
        put32(bytes, payloadSize);
        put16(bytes, nameLength);
        put16(bytes, 0);
        bytes.insert(bytes.end(), entry.name.begin(), entry.name.end());
        bytes.insert(bytes.end(), entry.payload.begin(), entry.payload.end());
        central.push_back({entry, offset});
    }
    const auto centralOffset = static_cast<std::uint32_t>(bytes.size());
    for (const auto& item : central) {
        const auto nameLength = static_cast<std::uint16_t>(item.entry.name.size());
        const auto payloadSize = static_cast<std::uint32_t>(item.entry.payload.size());
        put32(bytes, 0x02014b50U);
        put16(bytes, 0x0314);
        put16(bytes, 20);
        put16(bytes, item.entry.flags);
        put16(bytes, item.entry.method);
        put16(bytes, 0);
        put16(bytes, 0);
        put32(bytes, 0);
        put32(bytes, payloadSize);
        put32(bytes, payloadSize);
        put16(bytes, nameLength);
        put16(bytes, 0);
        put16(bytes, 0);
        put16(bytes, 0);
        put16(bytes, 0);
        put32(bytes, item.entry.attributes);
        put32(bytes, item.offset);
        bytes.insert(bytes.end(), item.entry.name.begin(), item.entry.name.end());
    }
    const auto centralSize = static_cast<std::uint32_t>(bytes.size()) - centralOffset;
    put32(bytes, 0x06054b50U);
    put16(bytes, 0);
    put16(bytes, 0);
    put16(bytes, static_cast<std::uint16_t>(entries.size()));
    put16(bytes, static_cast<std::uint16_t>(entries.size()));
    put32(bytes, centralSize);
    put32(bytes, centralOffset);
    put16(bytes, 0);
    return bytes;
}

class TempDirectory {
public:
    TempDirectory() {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path_ = std::filesystem::temp_directory_path() /
            ("dsa-scan-" + std::to_string(stamp));
        std::filesystem::create_directory(path_);
    }
    ~TempDirectory() { std::error_code ignored; std::filesystem::remove_all(path_, ignored); }
    const std::filesystem::path& path() const { return path_; }
private:
    std::filesystem::path path_;
};

void writeBytes(const std::filesystem::path& path, const std::vector<unsigned char>& bytes) {
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!file) throw std::runtime_error("cannot write ZIP fixture");
}

void testEmptyAndMalformedZip() {
    TempDirectory temp;
    const auto emptyPath = temp.path() / "empty.zip";
    writeBytes(emptyPath, makeZip({}));
    const zipscan::Report empty = zipscan::inspectFile(emptyPath.string());
    expect(empty.complete && empty.entryCount == 0, "empty ZIP should scan completely");
    expect(empty.breadthFirstOrder == std::vector<std::string>{"root"}, "empty ZIP graph should contain root");
    expect(zipscan::formatReport(empty).find("Expansion ratio: n/a") != std::string::npos,
           "empty ZIP ratio should be unavailable");

    const auto badPath = temp.path() / "bad.zip";
    writeBytes(badPath, {0x01, 0x02, 0x03, 0x04});
    bool rejected = false;
    try { (void)zipscan::inspectFile(badPath.string()); }
    catch (const std::runtime_error&) { rejected = true; }
    expect(rejected, "malformed ZIP should be rejected");
}

void testMetadataAndNoExtraction() {
    TempDirectory temp;
    const auto path = temp.path() / "sample.zip";
    writeBytes(path, makeZip({{"docs/a.txt"}, {"images/b.png"}}));
    const zipscan::Report report = zipscan::inspectFile(path.string());
    expect(report.complete && report.entryCount == 2, "small ZIP metadata should be read");
    expect(report.fileCount == 2 && report.uncompressedBytes == 2, "metadata counts should match central directory");
    expect(report.declaredEntryCount == 2, "declared entry count should match ZIP directory");
    expect(report.breadthFirstOrder == std::vector<std::string>{
               "root", "docs", "images", "docs/a.txt", "images/b.png"},
           "BFS should visit both folders before the files");
    std::size_t files = 0;
    for (const auto& item : std::filesystem::directory_iterator(temp.path())) {
        (void)item;
        ++files;
    }
    expect(files == 1, "scan must not create extracted files");

    const auto warningFolder = zipscan::inspectEntries({{"docs/run.exe", 1, 1}});
    bool folderSummaryFound = false;
    for (const auto& visit : warningFolder.breadthFirstDetails) {
        if (visit.path == "docs") {
            folderSummaryFound = visit.depth == 1 && visit.files == 1 && visit.warnings == 1;
        }
    }
    expect(folderSummaryFound, "BFS details should show folder depth, direct files and warnings");
}

void testStackAndGraph() {
    std::vector<zipscan::Entry> entries = {
        {"docs/../a.txt", 1, 1},
        {"a.txt", 2, 2},
        {"../escape.txt", 3, 3},
        {"C:\\outside.exe", 4, 4},
        {"/absolute.txt", 5, 5},
        {"folder\\mixed.txt", 6, 6},
        {"." , 7, 7},
        {std::string("bad\0name.txt", 12), 8, 8}
    };
    const zipscan::Report report = zipscan::inspectEntries(entries);
    expect(report.compressedBytes == 36 && report.uncompressedBytes == 36,
           "rejected and duplicate paths must still count declared sizes");
    expect(hasWarning(report, "parent_segment") && hasWarning(report, "root_escape"),
           "parent traversal should be reported");
    expect(hasWarning(report, "absolute_path") && hasWarning(report, "nul_path"),
           "absolute and NUL names should be rejected");
    expect(hasWarning(report, "duplicate_path"), "normalized duplicate should be flagged");
    expect(hasWarning(report, "empty_path"), "empty normalized path should be rejected");
    expect(std::find(report.breadthFirstOrder.begin(), report.breadthFirstOrder.end(), "a.txt") !=
               report.breadthFirstOrder.end(), "safe path should remain in graph");
    expect(std::find(report.breadthFirstOrder.begin(), report.breadthFirstOrder.end(), "escape.txt") ==
               report.breadthFirstOrder.end(), "root escaping path must not enter graph");

    const auto conflict = zipscan::inspectEntries({{"a", 1, 1}, {"a/b.txt", 1, 1}});
    expect(hasWarning(conflict, "path_type_conflict"),
           "a path declared as a file must be flagged when used as a folder");
    expect(conflict.fileCount == 2, "path conflict should not remove declared files from the entry count");
}

void testRatioAndSizeLimits() {
    const auto exact = zipscan::inspectEntries({{"exact.bin", 20, 400}});
    expect(!hasWarning(exact, "entry_expansion_ratio"), "exactly 20x should not cross a greater-than threshold");
    const auto bomb = zipscan::inspectEntries({{"large.bin", 20, 500}});
    expect(hasWarning(bomb, "entry_expansion_ratio"), "25x entry should be warned");
    expect(hasWarning(bomb, "total_expansion_ratio"), "aggregate ratio should also be checked");
    const auto fractional = zipscan::inspectEntries({{"fraction.bin", 2, 41}});
    expect(zipscan::formatReport(fractional).find("ratio 20.50x") != std::string::npos,
           "ratio warnings should keep the fractional value");

    const auto zero = zipscan::inspectEntries({{"empty.dat", 0, 0}});
    expect(!hasWarning(zero, "zero_compressed_size"), "0/0 should remain unavailable, not a bomb warning");
    expect(zipscan::formatReport(zero).find("Expansion ratio: n/a") != std::string::npos,
           "0/0 aggregate ratio should print n/a");
    const auto noCompressed = zipscan::inspectEntries({{"odd.bin", 0, 2}});
    expect(hasWarning(noCompressed, "zero_compressed_size") && hasWarning(noCompressed, "zero_compressed_total"),
           "positive output over zero compressed bytes should warn");
    expect(zipscan::formatReport(noCompressed).find("Expansion ratio: unbounded") != std::string::npos,
           "positive output over zero should print unbounded");

    const auto total = zipscan::inspectEntries({{"a.bin", 100, 600}, {"b.bin", 100, 600}}, 0, 1000);
    expect(total.uncompressedBytes == 1200 && hasWarning(total, "total_size_limit"),
           "declared total should be checked across entries");
    const auto overflow = zipscan::inspectEntries({{"one.bin", UINT64_MAX, UINT64_MAX}, {"two.bin", 1, 1}});
    expect(!overflow.complete && overflow.compressedBytes == UINT64_MAX &&
               hasWarning(overflow, "size_overflow"), "totals should saturate and report overflow");
}

void testSuffixTreeAndWarnings() {
    const std::vector<zipscan::Entry> entries = {
        {"report.pdf.EXE", 1, 1},
        {"backup.zip", 1, 1},
        {".notes", 1, 1},
        {"hidden.txt", 1, 1, 0x02},
        {"runner.CMD", 1, 1},
        {"link.txt", 1, 1, 0120777U << 16},
        {"encrypted.bin", 1, 1, 0, 1},
        {"unusual.bin", 1, 1, 0, 0, 12}
    };
    const zipscan::Report report = zipscan::inspectEntries(entries);
    expect(hasWarning(report, "executable_suffix"), "executable suffix should be reported");
    expect(hasWarning(report, "misleading_double_extension"), "document then executable suffix should be reported");
    expect(hasWarning(report, "nested_archive"), "nested archive suffix should be reported without recursion");
    expect(hasWarning(report, "hidden_entry"), "dot names and hidden attributes should be reported");
    expect(hasWarning(report, "symbolic_link"), "Unix symlink attribute should be reported");
    expect(hasWarning(report, "encrypted_entry") && hasWarning(report, "compression_method"),
           "encrypted and unusual entries should be described from metadata");
    expect(suffixCount(report, "exe") == 1 && suffixCount(report, "cmd") == 1 &&
               suffixCount(report, "other") == 3,
           "suffix counts should include known and other suffixes");
    expect(std::is_sorted(report.suffixCounts.begin(), report.suffixCounts.end(),
                          [](const auto& lhs, const auto& rhs) { return lhs.first < rhs.first; }),
           "BST counts should be printed in key order");
}

void testWideAndDeepCaps() {
    std::vector<zipscan::Entry> wide;
    for (int i = 0; i < 24; ++i) {
        const std::string folder = "folder" + std::to_string(i);
        wide.push_back({folder + "/item.txt", 1, 1});
    }
    const zipscan::Report report = zipscan::inspectEntries(wide);
    expect(report.breadthFirstOrder.size() == 49, "wide graph should contain root, folders and files");
    for (std::size_t i = 1; i <= 24; ++i) {
        expect(report.breadthFirstOrder[i] == "folder" + std::to_string(i - 1),
               "wide BFS should preserve archive order at folder depth");
    }
    std::string deep;
    for (int i = 0; i < 65; ++i) {
        if (!deep.empty()) deep.push_back('/');
        deep += "d";
    }
    const zipscan::Report depth = zipscan::inspectEntries({{deep, 1, 1}});
    expect(!depth.complete && hasWarning(depth, "path_depth_limit"),
           "paths over the component limit should be flagged as incomplete");
    std::vector<zipscan::Entry> manyVertices;
    manyVertices.reserve(zipscan::maxGraphVertices);
    for (std::size_t i = 0; i < zipscan::maxGraphVertices; ++i) {
        manyVertices.push_back({"node" + std::to_string(i), 0, 0});
    }
    const zipscan::Report graphCapped = zipscan::inspectEntries(manyVertices);
    expect(!graphCapped.complete && hasWarning(graphCapped, "graph_limit"),
           "graph vertex cap should stop adding nodes and mark the scan incomplete");
    std::vector<zipscan::Entry> tooMany(zipscan::maxEntries + 1, {"x.txt", 0, 0});
    const zipscan::Report capped = zipscan::inspectEntries(tooMany);
    expect(!capped.complete && capped.entryCount == zipscan::maxEntries &&
               capped.declaredEntryCount == zipscan::maxEntries + 1 &&
               hasWarning(capped, "entry_limit"),
           "entry cap should report scanned and declared counts");
}

void testArchiveSizeAndEntryCountCaps() {
    TempDirectory temp;
    const auto oversized = temp.path() / "oversized.zip";
    std::ofstream(oversized, std::ios::binary).close();
    std::filesystem::resize_file(oversized, zipscan::maxArchiveBytes + 1);
    const zipscan::Report tooLarge = zipscan::inspectFile(oversized.string());
    expect(!tooLarge.complete && tooLarge.archiveBytes == zipscan::maxArchiveBytes + 1 &&
               hasWarning(tooLarge, "archive_size_limit") &&
               tooLarge.breadthFirstDetails.front().warnings == 1,
           "oversized archive should return an incomplete report without parsing");

    const auto longNamePath = temp.path() / "long-name.zip";
    writeBytes(longNamePath, makeZip({{std::string(4097, 'a')}}));
    const zipscan::Report longName = zipscan::inspectFile(longNamePath.string());
    expect(!longName.complete && hasWarning(longName, "filename_limit") &&
               !hasWarning(longName, "nul_path") &&
               longName.breadthFirstDetails.front().warnings == 1,
           "overlong filename should be summarized as unavailable metadata");

    std::vector<FixtureEntry> metadataEntries;
    metadataEntries.reserve(1100);
    for (std::size_t i = 0; i < 1100; ++i) {
        const std::string prefix = "file" + std::to_string(i) + "_";
        metadataEntries.push_back({prefix + std::string(4096 - prefix.size() - 4, 'a') + ".txt"});
    }
    const auto metadataPath = temp.path() / "metadata-limit.zip";
    writeBytes(metadataPath, makeZip(metadataEntries));
    const zipscan::Report metadata = zipscan::inspectFile(metadataPath.string());
    expect(!metadata.complete && hasWarning(metadata, "metadata_limit") &&
               !hasWarning(metadata, "nul_path") &&
               metadata.breadthFirstDetails.front().warnings == 1,
           "metadata cap should avoid classifying skipped names and update BFS warning totals");

    std::vector<FixtureEntry> entries;
    entries.reserve(zipscan::maxEntries + 1);
    for (std::size_t i = 0; i <= zipscan::maxEntries; ++i) {
        entries.push_back({"item" + std::to_string(i) + ".txt"});
    }
    const auto manyEntries = temp.path() / "many.zip";
    writeBytes(manyEntries, makeZip(entries));
    const zipscan::Report capped = zipscan::inspectFile(manyEntries.string());
    expect(!capped.complete && capped.entryCount == zipscan::maxEntries &&
               capped.declaredEntryCount == zipscan::maxEntries + 1 &&
               hasWarning(capped, "entry_limit") && !hasWarning(capped, "metadata_limit"),
           "ZIP entry cap should retain the declared count and identify the entry limit");
    expect(zipscan::formatReport(capped).find("scanned of 10001 declared") != std::string::npos,
           "CLI report should expose the exact declared entry count");
    expect(capped.breadthFirstDetails.front().warnings >= 1,
           "entry-limit warning should be included in the root BFS summary");
}

}  // namespace

int main(int argc, char* argv[]) {
    try {
        if (argc == 3 && std::string(argv[1]) == "--write-fixture") {
            writeBytes(argv[2], makeZip({{"docs/a.txt"}, {"images/b.png"}}));
            return 0;
        }
        if (argc != 1) throw std::runtime_error("usage: test_scan [--write-fixture PATH]");
        testEmptyAndMalformedZip();
        testMetadataAndNoExtraction();
        testStackAndGraph();
        testRatioAndSizeLimits();
        testSuffixTreeAndWarnings();
        testWideAndDeepCaps();
        testArchiveSizeAndEntryCountCaps();
        std::cout << "ZIP scan tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
