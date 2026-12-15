#ifndef ZIP_SCAN_H
#define ZIP_SCAN_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace zipscan {

struct Entry {
    std::string name;
    std::uint64_t compressedSize = 0;
    std::uint64_t uncompressedSize = 0;
    std::uint32_t externalAttributes = 0;
    std::uint16_t flags = 0;
    std::uint16_t compressionMethod = 0;
    bool nameAvailable = true;
};

struct Warning {
    std::string code;
    std::string path;
    std::string reason;
    std::uint64_t value = 0;
    bool hasValue = false;
    double ratio = 0.0;
    bool hasRatio = false;
};

struct BfsVisit {
    std::string path;
    std::size_t depth = 0;
    bool directory = false;
    std::size_t files = 0;
    std::size_t warnings = 0;
};

struct Report {
    std::uint64_t archiveBytes = 0;
    std::uint64_t compressedBytes = 0;
    std::uint64_t uncompressedBytes = 0;
    std::uint64_t declaredEntryCount = 0;
    std::size_t entryCount = 0;
    std::size_t fileCount = 0;
    std::size_t directoryCount = 0;
    bool complete = true;
    std::vector<std::string> breadthFirstOrder;
    std::vector<BfsVisit> breadthFirstDetails;
    std::vector<std::pair<std::string, std::size_t>> suffixCounts;
    std::vector<Warning> warnings;
};

constexpr std::uint64_t maxArchiveBytes = 64ULL * 1024 * 1024;
constexpr std::uint64_t maxDeclaredBytes = 1024ULL * 1024 * 1024;
constexpr std::uint64_t maxEntries = 10000;
constexpr std::size_t maxGraphVertices = 8192;
constexpr std::uint64_t expansionRatioLimit = 20;

Report inspectFile(const std::string& path);
Report inspectEntries(const std::vector<Entry>& entries,
                      std::uint64_t archiveBytes = 0,
                      std::uint64_t totalLimit = maxDeclaredBytes,
                      std::uint64_t ratioLimit = expansionRatioLimit);
std::string formatReport(const Report& report);

}  // namespace zipscan

#endif
