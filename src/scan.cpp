#include "scan.h"

#include <minizip/ioapi.h>
#include <minizip/unzip.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace zipscan {
namespace {

constexpr std::size_t maxPathDepth = 64;
constexpr std::uint64_t maxMetadataBytes = 4ULL * 1024 * 1024;
constexpr std::size_t maxFilenameBytes = 4096;

struct Vertex {
    std::string path;
    std::size_t depth = 0;
    bool directory = true;
    std::size_t parent = 0;
    std::size_t directFiles = 0;
    std::size_t warningCount = 0;
    std::vector<std::size_t> children;
};

struct SuffixNode {
    explicit SuffixNode(std::string value) : key(std::move(value)) {}
    std::string key;
    std::size_t count = 0;
    std::unique_ptr<SuffixNode> left;
    std::unique_ptr<SuffixNode> right;
};

void warn(Report& report, const std::string& code, const std::string& path,
          const std::string& reason, std::uint64_t value = 0, bool hasValue = false) {
    report.warnings.push_back({code, path, reason, value, hasValue});
}

void warnRatio(Report& report, const std::string& code, const std::string& path,
               const std::string& reason, std::uint64_t expanded, std::uint64_t compressed) {
    Warning warning{code, path, reason};
    warning.ratio = static_cast<double>(expanded) / static_cast<double>(compressed);
    warning.hasRatio = true;
    report.warnings.push_back(std::move(warning));
}

void addLateWarningsToBfsRoot(Report& report, std::size_t previousWarningCount) {
    if (!report.breadthFirstDetails.empty() && report.warnings.size() > previousWarningCount) {
        report.breadthFirstDetails.front().warnings += report.warnings.size() - previousWarningCount;
    }
}

bool addChecked(std::uint64_t& total, std::uint64_t value) {
    if (value > UINT64_MAX - total) {
        total = UINT64_MAX;
        return false;
    }
    total += value;
    return true;
}

std::string lowercase(std::string value) {
    for (char& ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

std::string printable(const std::string& value) {
    std::ostringstream out;
    for (unsigned char ch : value) {
        if (ch >= 0x20 && ch != 0x7f) {
            out << static_cast<char>(ch);
        } else {
            out << "\\x" << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<unsigned int>(ch) << std::dec;
        }
    }
    return out.str();
}

bool isDrivePath(const std::string& path) {
    return path.size() >= 2 && std::isalpha(static_cast<unsigned char>(path[0])) &&
           path[1] == ':';
}

struct NormalizedPath {
    bool valid = true;
    bool directory = false;
    std::vector<std::string> parts;
    std::string joined;
};

NormalizedPath normalizePath(const Entry& entry, Report& report) {
    NormalizedPath result;
    const std::string& name = entry.name;
    const bool directoryAttribute = (entry.externalAttributes & 0x10U) != 0 ||
        (((entry.externalAttributes >> 16) & 0170000U) == 0040000U);
    result.directory = !name.empty() &&
        (name.back() == '/' || name.back() == '\\' || directoryAttribute);
    if (name.find('\0') != std::string::npos) {
        warn(report, "nul_path", printable(name), "path contains a NUL byte");
        result.valid = false;
    }
    if ((!name.empty() && (name.front() == '/' || name.front() == '\\')) || isDrivePath(name)) {
        warn(report, "absolute_path", printable(name), "absolute and drive paths are not accepted");
        result.valid = false;
    }
    if (!result.valid) return result;

    std::array<std::string, maxPathDepth> stack{};
    std::size_t depth = 0;
    std::string part;
    const auto consume = [&]() {
        if (part.empty() || part == ".") {
            part.clear();
            return true;
        }
        if (part == "..") {
            warn(report, "parent_segment", printable(name), "parent path segment was encountered");
            if (depth == 0) {
                warn(report, "root_escape", printable(name), "parent segment would escape the archive root");
                result.valid = false;
                part.clear();
                return true;
            }
            --depth;
            part.clear();
            return true;
        }
        if (depth == maxPathDepth) {
            warn(report, "path_depth_limit", printable(name),
                 "path exceeds the 64-component limit", maxPathDepth, true);
            result.valid = false;
            report.complete = false;
            part.clear();
            return false;
        }
        stack[depth++] = part;
        part.clear();
        return true;
    };

    for (char ch : name) {
        if (ch == '/' || ch == '\\') {
            if (!consume()) return result;
        } else {
            part.push_back(ch);
        }
    }
    if (!consume()) return result;
    if (!result.valid) return result;
    result.parts.assign(stack.begin(), stack.begin() + static_cast<std::ptrdiff_t>(depth));
    for (const auto& component : result.parts) {
        if (!result.joined.empty()) result.joined.push_back('/');
        result.joined += component;
    }
    if (result.parts.empty()) {
        warn(report, "empty_path", printable(name), "entry has no usable path components");
        result.valid = false;
    }
    return result;
}

void insertSuffix(std::unique_ptr<SuffixNode>& node, const std::string& key) {
    if (!node) {
        node = std::make_unique<SuffixNode>(key);
    } else if (key < node->key) {
        insertSuffix(node->left, key);
    } else if (key > node->key) {
        insertSuffix(node->right, key);
    }
}

SuffixNode* findSuffix(SuffixNode* node, const std::string& key) {
    while (node && node->key != key) {
        node = key < node->key ? node->left.get() : node->right.get();
    }
    return node;
}

void collectSuffixes(const SuffixNode* node, Report& report) {
    if (!node) return;
    collectSuffixes(node->left.get(), report);
    report.suffixCounts.emplace_back(node->key, node->count);
    collectSuffixes(node->right.get(), report);
}

std::string finalSuffix(const std::string& name) {
    const std::size_t slash = name.find_last_of("/\\");
    const std::string leaf = name.substr(slash == std::string::npos ? 0 : slash + 1);
    const std::size_t dot = leaf.find_last_of('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 == leaf.size()) return "other";
    return lowercase(leaf.substr(dot + 1));
}

std::string priorSuffix(const std::string& name) {
    const std::size_t slash = name.find_last_of("/\\");
    const std::string leaf = name.substr(slash == std::string::npos ? 0 : slash + 1);
    const std::size_t finalDot = leaf.find_last_of('.');
    if (finalDot == std::string::npos || finalDot == 0) return {};
    const std::string earlier = leaf.substr(0, finalDot);
    const std::size_t dot = earlier.find_last_of('.');
    if (dot == std::string::npos || dot + 1 == earlier.size()) return {};
    return lowercase(earlier.substr(dot + 1));
}

bool isExecutable(const std::string& suffix) {
    return suffix == "exe" || suffix == "dll" || suffix == "scr" ||
           suffix == "bat" || suffix == "cmd" || suffix == "js" ||
           suffix == "vbs" || suffix == "ps1" || suffix == "sh";
}

bool isDocumentSuffix(const std::string& suffix) {
    return suffix == "pdf" || suffix == "doc" || suffix == "docx" ||
           suffix == "txt" || suffix == "jpg" || suffix == "png";
}

bool ratioExceeds(std::uint64_t expanded, std::uint64_t compressed, std::uint64_t limit) {
    if (expanded == 0 || compressed == 0) return expanded > 0;
    if (limit == 0) return true;
    return compressed <= UINT64_MAX / limit && expanded > compressed * limit;
}

bool isSymlink(const Entry& entry) {
    return ((entry.externalAttributes >> 16) & 0170000U) == 0120000U;
}

struct UnzCloser {
    void operator()(void* file) const { if (file) unzClose(file); }
};

struct BoundedZipIo {
    zlib_filefunc64_def standard{};
    std::uint64_t openedBytes = 0;
    bool overLimit = false;
};

voidpf openBoundedZip(voidpf opaque, const void* path, int mode) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    voidpf file = io->standard.zopen64_file(io->standard.opaque, path, mode);
    if (!file) return nullptr;
    if (io->standard.zseek64_file(io->standard.opaque, file, 0, ZLIB_FILEFUNC_SEEK_END) != 0) {
        io->standard.zclose_file(io->standard.opaque, file);
        return nullptr;
    }
    const ZPOS64_T fileSize = io->standard.ztell64_file(io->standard.opaque, file);
    if (fileSize == static_cast<ZPOS64_T>(-1)) {
        io->standard.zclose_file(io->standard.opaque, file);
        return nullptr;
    }
    io->openedBytes = static_cast<std::uint64_t>(fileSize);
    if (io->standard.zseek64_file(io->standard.opaque, file, 0, ZLIB_FILEFUNC_SEEK_SET) != 0) {
        io->standard.zclose_file(io->standard.opaque, file);
        return nullptr;
    }
    if (io->openedBytes > maxArchiveBytes) {
        io->overLimit = true;
        io->standard.zclose_file(io->standard.opaque, file);
        return nullptr;
    }
    return file;
}

uLong readBoundedZip(voidpf opaque, voidpf file, void* buffer, uLong requested) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    const std::uint64_t position = static_cast<std::uint64_t>(
        io->standard.ztell64_file(io->standard.opaque, file));
    if (position >= io->openedBytes) return 0;
    const std::uint64_t remaining = io->openedBytes - position;
    const uLong bounded = static_cast<std::uint64_t>(requested) > remaining
        ? static_cast<uLong>(remaining) : requested;
    return io->standard.zread_file(io->standard.opaque, file, buffer, bounded);
}

uLong writeBoundedZip(voidpf opaque, voidpf file, const void* buffer, uLong size) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    return io->standard.zwrite_file(io->standard.opaque, file, buffer, size);
}

ZPOS64_T tellBoundedZip(voidpf opaque, voidpf file) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    return io->standard.ztell64_file(io->standard.opaque, file);
}

long seekBoundedZip(voidpf opaque, voidpf file, ZPOS64_T offset, int origin) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    return io->standard.zseek64_file(io->standard.opaque, file, offset, origin);
}

int closeBoundedZip(voidpf opaque, voidpf file) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    return io->standard.zclose_file(io->standard.opaque, file);
}

int errorBoundedZip(voidpf opaque, voidpf file) {
    auto* io = static_cast<BoundedZipIo*>(opaque);
    return io->standard.zerror_file(io->standard.opaque, file);
}

zlib_filefunc64_def boundedZipFunctions(BoundedZipIo& io) {
    fill_fopen64_filefunc(&io.standard);
    zlib_filefunc64_def functions = io.standard;
    functions.zopen64_file = openBoundedZip;
    functions.zread_file = readBoundedZip;
    functions.zwrite_file = writeBoundedZip;
    functions.ztell64_file = tellBoundedZip;
    functions.zseek64_file = seekBoundedZip;
    functions.zclose_file = closeBoundedZip;
    functions.zerror_file = errorBoundedZip;
    functions.opaque = &io;
    return functions;
}

Report archiveSizeLimitReport(std::uint64_t size) {
    Report report = inspectEntries({}, size);
    report.complete = false;
    const std::size_t warningStart = report.warnings.size();
    warn(report, "archive_size_limit", {}, "archive exceeds the 64 MiB metadata scan limit", size, true);
    addLateWarningsToBfsRoot(report, warningStart);
    return report;
}

}  // namespace

Report inspectEntries(const std::vector<Entry>& entries, std::uint64_t archiveBytes,
                      std::uint64_t totalLimit, std::uint64_t ratioLimit) {
    Report report;
    report.archiveBytes = archiveBytes;
    report.declaredEntryCount = entries.size();
    report.entryCount = std::min<std::size_t>(entries.size(), static_cast<std::size_t>(maxEntries));
    if (entries.size() > maxEntries) {
        report.complete = false;
        warn(report, "entry_limit", {}, "archive declares " + std::to_string(entries.size()) +
             " entries; the scan limit is 10,000", entries.size(), true);
    }

    std::unique_ptr<SuffixNode> suffixTree;
    for (const char* suffix : {"pdf", "exe", "zip", "bat", "cmd", "txt",
                               "jpg", "png", "doc", "docx", "dll", "js",
                               "scr", "vbs", "ps1", "sh", "7z", "jar",
                               "rar", "other"}) {
        insertSuffix(suffixTree, suffix);
    }

    std::vector<Vertex> graph;
    graph.reserve(std::min<std::size_t>(maxGraphVertices, entries.size() * 2 + 1));
    graph.push_back({"root", 0, true, 0, 0, report.warnings.size(), {}});
    std::unordered_map<std::string, std::size_t> vertexByPath;
    std::unordered_map<std::string, bool> seenPaths;
    std::uint64_t metadataBytes = 0;
    bool metadataStopped = false;

    const std::size_t processCount = std::min<std::size_t>(entries.size(), maxEntries);
    for (std::size_t index = 0; index < processCount; ++index) {
        const Entry& entry = entries[index];
        const std::size_t warningStart = report.warnings.size();
        if (!addChecked(report.compressedBytes, entry.compressedSize)) {
            report.complete = false;
            warn(report, "size_overflow", printable(entry.name), "compressed-size total overflowed");
        }
        if (!addChecked(report.uncompressedBytes, entry.uncompressedSize)) {
            report.complete = false;
            warn(report, "size_overflow", printable(entry.name), "uncompressed-size total overflowed");
        }
        if (entry.compressedSize == 0 && entry.uncompressedSize > 0) {
            warn(report, "zero_compressed_size", printable(entry.name),
                 "positive declared output has no declared compressed bytes", entry.uncompressedSize, true);
        } else if (ratioExceeds(entry.uncompressedSize, entry.compressedSize, ratioLimit)) {
            warnRatio(report, "entry_expansion_ratio", printable(entry.name),
                      "declared entry expansion exceeds the configured ratio limit",
                      entry.uncompressedSize, entry.compressedSize);
        }
        if (entry.flags & 1U) {
            warn(report, "encrypted_entry", printable(entry.name),
                 "entry is encrypted; its contents were not opened");
        }
        if (entry.compressionMethod != 0 && entry.compressionMethod != 8) {
            warn(report, "compression_method", printable(entry.name),
                 "entry uses a compression method outside the common stored/deflate set",
                 entry.compressionMethod, true);
        }
        if (isSymlink(entry)) {
            warn(report, "symbolic_link", printable(entry.name),
                 "entry is marked as a symbolic link in external attributes");
        }
        if (!entry.nameAvailable) {
            report.complete = false;
            graph[0].warningCount += report.warnings.size() - warningStart;
            continue;
        }
        if (metadataStopped) {
            graph[0].warningCount += report.warnings.size() - warningStart;
            continue;
        }
        if (!addChecked(metadataBytes, entry.name.size()) || metadataBytes > maxMetadataBytes) {
            report.complete = false;
            warn(report, "metadata_limit", printable(entry.name),
                 "filename metadata exceeds the 4 MiB scan limit", metadataBytes, true);
            metadataStopped = true;
            graph[0].warningCount += report.warnings.size() - warningStart;
            continue;
        }

        const bool directoryAttribute = (entry.externalAttributes & 0x10U) != 0 ||
            (((entry.externalAttributes >> 16) & 0170000U) == 0040000U);
        const NormalizedPath normalized = normalizePath(entry, report);
        const bool isDirectory = normalized.directory || directoryAttribute;
        if (!normalized.valid) {
            graph[0].warningCount += report.warnings.size() - warningStart;
            continue;
        }

        if (!seenPaths.emplace(normalized.joined, true).second) {
            warn(report, "duplicate_path", printable(normalized.joined),
                 "another entry normalizes to the same archive path");
        }

        std::size_t parent = 0;
        std::string prefix;
        bool graphPathComplete = true;
        for (std::size_t partIndex = 0; partIndex < normalized.parts.size(); ++partIndex) {
            const std::string& part = normalized.parts[partIndex];
            if (!prefix.empty()) prefix.push_back('/');
            prefix += part;
            const bool leaf = partIndex + 1 == normalized.parts.size();
            auto found = vertexByPath.find(prefix);
            std::size_t current = 0;
            if (found == vertexByPath.end()) {
                if (graph.size() >= maxGraphVertices) {
                    report.complete = false;
                    warn(report, "graph_limit", printable(normalized.joined),
                         "directory graph exceeds the 8,192-vertex limit", graph.size(), true);
                    graphPathComplete = false;
                    break;
                }
                current = graph.size();
                const bool vertexIsDirectory = !leaf || isDirectory;
                graph.push_back({prefix, graph[parent].depth + 1, vertexIsDirectory, parent, 0, 0, {}});
                vertexByPath.emplace(prefix, current);
                graph[parent].children.push_back(current);
            } else {
                current = found->second;
                if (!leaf && !graph[current].directory) {
                    warn(report, "path_type_conflict", printable(prefix),
                         "path is declared as a file and also used as a directory");
                    graph[current].directory = true;
                }
                if (leaf && graph[current].directory != isDirectory) {
                    warn(report, "path_type_conflict", printable(normalized.joined),
                         "path is declared as both a file and a directory");
                }
                if (leaf) graph[current].directory = graph[current].directory || isDirectory;
            }
            parent = current;
        }
        if (!graphPathComplete) {
            graph[0].warningCount += report.warnings.size() - warningStart;
            continue;
        }

        if (isDirectory) {
            ++report.directoryCount;
        } else {
            ++report.fileCount;
            ++graph[graph[parent].directory ? parent : graph[parent].parent].directFiles;
            const std::string suffix = finalSuffix(normalized.joined);
            SuffixNode* suffixNode = findSuffix(suffixTree.get(), suffix);
            if (!suffixNode) suffixNode = findSuffix(suffixTree.get(), "other");
            ++suffixNode->count;
            if (isExecutable(suffix)) {
                warn(report, "executable_suffix", printable(normalized.joined),
                     "final suffix identifies an executable or script type");
                if (isDocumentSuffix(priorSuffix(normalized.joined))) {
                    warn(report, "misleading_double_extension", printable(normalized.joined),
                         "document or image suffix is followed by an executable suffix");
                }
            }
            if (suffix == "zip" || suffix == "jar" || suffix == "7z" || suffix == "rar") {
                warn(report, "nested_archive", printable(normalized.joined),
                     "entry appears to be another archive; nested content was not opened");
            }
        }

        bool hidden = false;
        for (const auto& component : normalized.parts) {
            if (!component.empty() && component[0] == '.') hidden = true;
        }
        if ((entry.externalAttributes & 0x02U) != 0 || hidden) {
            warn(report, "hidden_entry", printable(normalized.joined),
                 "entry name or DOS attributes mark it as hidden");
        }
        const std::size_t folder = isDirectory ? parent :
            (graph[parent].directory ? parent : graph[parent].parent);
        graph[folder].warningCount += report.warnings.size() - warningStart;
    }

    const std::size_t summaryWarningStart = report.warnings.size();
    if (report.uncompressedBytes > totalLimit) {
        warn(report, "total_size_limit", {}, "declared total output exceeds the configured limit",
             report.uncompressedBytes, true);
    }
    if (report.compressedBytes == 0 && report.uncompressedBytes > 0) {
        warn(report, "zero_compressed_total", {},
             "positive declared total output has no compressed bytes; ratio is unbounded",
             report.uncompressedBytes, true);
    } else if (ratioExceeds(report.uncompressedBytes, report.compressedBytes, ratioLimit)) {
        warnRatio(report, "total_expansion_ratio", {},
                  "declared archive expansion exceeds the configured ratio limit",
                  report.uncompressedBytes, report.compressedBytes);
    }
    graph[0].warningCount += report.warnings.size() - summaryWarningStart;

    std::vector<std::size_t> queue(graph.size());
    std::vector<bool> visited(graph.size(), false);
    std::size_t head = 0;
    std::size_t tail = 0;
    queue[tail++] = 0;
    visited[0] = true;
    while (head < tail) {
        const std::size_t current = queue[head++];
        report.breadthFirstOrder.push_back(graph[current].path);
        report.breadthFirstDetails.push_back({graph[current].path, graph[current].depth,
            graph[current].directory, graph[current].directFiles, graph[current].warningCount});
        for (std::size_t child : graph[current].children) {
            if (child == current || visited[child]) continue;
            visited[child] = true;
            if (tail < queue.size()) queue[tail++] = child;
        }
    }
    collectSuffixes(suffixTree.get(), report);
    return report;
}

Report inspectFile(const std::string& path) {
    std::error_code error;
    const std::uintmax_t size = std::filesystem::file_size(path, error);
    if (error) throw std::runtime_error("Cannot read ZIP file size: " + error.message());
    if (size > maxArchiveBytes) return archiveSizeLimitReport(static_cast<std::uint64_t>(size));
    BoundedZipIo io;
    zlib_filefunc64_def fileFunctions = boundedZipFunctions(io);
    std::unique_ptr<void, UnzCloser> archive(unzOpen2_64(path.c_str(), &fileFunctions));
    if (!archive) {
        if (io.overLimit) return archiveSizeLimitReport(io.openedBytes);
        throw std::runtime_error("Cannot open ZIP central directory");
    }
    const std::uint64_t openedArchiveBytes = io.openedBytes;

    unz_global_info64 globalInfo{};
    if (unzGetGlobalInfo64(archive.get(), &globalInfo) != UNZ_OK) {
        throw std::runtime_error("Cannot read ZIP directory summary");
    }
    if (globalInfo.number_entry == 0) {
        if (unzClose(archive.release()) != UNZ_OK) throw std::runtime_error("Cannot close ZIP file");
        return inspectEntries({}, openedArchiveBytes);
    }
    const std::uint64_t boundedEntries = std::min<std::uint64_t>(globalInfo.number_entry, maxEntries);
    std::vector<Entry> entries;
    entries.reserve(static_cast<std::size_t>(boundedEntries));
    std::uint64_t metadataBytes = 0;
    bool metadataStopped = false;
    bool filenameLimitHit = false;
    bool metadataLimitHit = false;
    int status = unzGoToFirstFile(archive.get());
    for (std::uint64_t index = 0; index < boundedEntries && status == UNZ_OK; ++index) {
        unz_file_info64 info{};
        if (unzGetCurrentFileInfo64(archive.get(), &info, nullptr, 0, nullptr, 0, nullptr, 0) != UNZ_OK) {
            throw std::runtime_error("Cannot read ZIP entry metadata");
        }
        Entry entry;
        if (info.size_filename > maxFilenameBytes) {
            filenameLimitHit = true;
            entry.nameAvailable = false;
        } else if (!metadataStopped && info.size_filename <= maxMetadataBytes - metadataBytes) {
            metadataBytes += info.size_filename;
            std::vector<char> name(static_cast<std::size_t>(info.size_filename) + 1, '\0');
            if (unzGetCurrentFileInfo64(archive.get(), &info, name.data(),
                                        static_cast<uLong>(name.size()), nullptr, 0, nullptr, 0) != UNZ_OK) {
                throw std::runtime_error("Cannot read ZIP entry name");
            }
            entry.name.assign(name.data(), static_cast<std::size_t>(info.size_filename));
        } else {
            metadataStopped = true;
            metadataLimitHit = true;
            entry.nameAvailable = false;
        }
        entry.compressedSize = static_cast<std::uint64_t>(info.compressed_size);
        entry.uncompressedSize = static_cast<std::uint64_t>(info.uncompressed_size);
        entry.externalAttributes = static_cast<std::uint32_t>(info.external_fa);
        entry.flags = static_cast<std::uint16_t>(info.flag);
        entry.compressionMethod = static_cast<std::uint16_t>(info.compression_method);
        entries.push_back(std::move(entry));
        status = unzGoToNextFile(archive.get());
    }
    if (status != UNZ_END_OF_LIST_OF_FILE && entries.size() < boundedEntries &&
        metadataBytes <= maxMetadataBytes) {
        throw std::runtime_error("ZIP central directory ended before its declared entry count");
    }
    const int closeStatus = unzClose(archive.release());
    if (closeStatus != UNZ_OK) throw std::runtime_error("Cannot close ZIP file");
    Report report = inspectEntries(entries, openedArchiveBytes);
    const std::size_t warningStart = report.warnings.size();
    report.declaredEntryCount = static_cast<std::uint64_t>(globalInfo.number_entry);
    if (filenameLimitHit) {
        report.complete = false;
        warn(report, "filename_limit", {},
             "one or more filenames exceed the 4,096-byte scan limit");
    }
    if (metadataLimitHit) {
        report.complete = false;
        warn(report, "metadata_limit", {},
             "scan skipped one or more filenames after reaching the 4 MiB metadata limit",
             metadataBytes, true);
    }
    if (globalInfo.number_entry > entries.size()) {
        report.complete = false;
        if (globalInfo.number_entry > maxEntries && entries.size() == maxEntries) {
            warn(report, "entry_limit", {}, "archive declares " +
                 std::to_string(globalInfo.number_entry) +
                 " entries; the scan limit is 10,000", globalInfo.number_entry, true);
        } else {
            warn(report, "metadata_limit", {},
                 "scan read " + std::to_string(entries.size()) + " of " +
                 std::to_string(globalInfo.number_entry) + " declared entry records",
                 entries.size(), true);
        }
    }
    addLateWarningsToBfsRoot(report, warningStart);
    return report;
}

std::string formatReport(const Report& report) {
    std::ostringstream out;
    out << "Archive: " << report.archiveBytes << " bytes\n"
        << "Entries: " << report.entryCount;
    if (report.declaredEntryCount > report.entryCount) {
        out << " scanned of " << report.declaredEntryCount << " declared";
    }
    out << " (files " << report.fileCount << ", directories " << report.directoryCount << ")\n"
        << "Declared sizes in records read: " << report.compressedBytes << " compressed -> "
        << report.uncompressedBytes << " uncompressed\n";
    if (report.compressedBytes == 0 && report.uncompressedBytes == 0) {
        out << "Expansion ratio: n/a\n";
    } else if (report.compressedBytes == 0) {
        out << "Expansion ratio: unbounded\n";
    } else {
        out << "Expansion ratio: " << std::fixed << std::setprecision(2)
            << (static_cast<double>(report.uncompressedBytes) / report.compressedBytes) << "x\n";
    }
    out << "Directory BFS: ";
    for (std::size_t i = 0; i < report.breadthFirstOrder.size(); ++i) {
        if (i) out << " -> ";
        out << printable(report.breadthFirstOrder[i]);
        if (i < report.breadthFirstDetails.size()) {
            const BfsVisit& visit = report.breadthFirstDetails[i];
            out << " (depth " << visit.depth;
            if (visit.directory) {
                out << ", files " << visit.files << ", warnings " << visit.warnings;
            }
            out << ')';
        }
    }
    out << "\nSuffix counts (BST in-order):\n";
    for (const auto& item : report.suffixCounts) {
        out << "  ." << item.first << ": " << item.second << '\n';
    }
    out << "Warnings:\n";
    if (report.warnings.empty()) out << "  none\n";
    for (const Warning& warning : report.warnings) {
        out << "  [" << warning.code << "]";
        if (!warning.path.empty()) out << " " << warning.path;
        out << ": " << warning.reason;
        if (warning.hasValue) out << " (value " << warning.value << ')';
        if (warning.hasRatio) {
            out << " (ratio " << std::fixed << std::setprecision(2) << warning.ratio << "x)";
        }
        out << '\n';
    }
    out << (report.complete ? "Scan complete; no files were extracted.\n"
                            : "Scan incomplete; no files were extracted.\n");
    return out.str();
}

}  // namespace zipscan
