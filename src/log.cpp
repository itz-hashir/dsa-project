#include "log.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

namespace activity {
namespace {
constexpr std::size_t maxRecordLength = 256;

bool validAction(std::string_view action) {
    return action == "compress" || action == "decompress" || action == "verify" ||
           action == "compare" || action == "scan" || action == "history" ||
           action == "stats" || action == "invalid";
}

bool validCodec(std::string_view codec) {
    return codec == "huffman" || codec == "lz77";
}

bool validTimestamp(std::string_view value) {
    if (value.size() != 20 || value[4] != '-' || value[7] != '-' || value[10] != 'T' ||
        value[13] != ':' || value[16] != ':' || value[19] != 'Z') {
        return false;
    }
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 4 || i == 7 || i == 10 || i == 13 || i == 16 || i == 19) continue;
        if (value[i] < '0' || value[i] > '9') return false;
    }
    return true;
}

std::string nowUtc() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    if (!gmtime_r(&now, &utc)) return {};
    std::array<char, 21> buffer{};
    if (std::strftime(buffer.data(), buffer.size(), "%Y-%m-%dT%H:%M:%SZ", &utc) == 0) return {};
    return buffer.data();
}

bool parseUnsigned(std::string_view value, std::uint64_t& out) {
    if (value.empty()) return false;
    std::uint64_t parsed = 0;
    for (const char character : value) {
        if (character < '0' || character > '9') return false;
        const std::uint64_t digit = static_cast<std::uint64_t>(character - '0');
        if (parsed > (UINT64_MAX - digit) / 10) return false;
        parsed = parsed * 10 + digit;
    }
    out = parsed;
    return true;
}

std::array<std::string_view, 13> fields(std::string_view line, bool& ok) {
    std::array<std::string_view, 13> result{};
    std::size_t start = 0;
    for (std::size_t field = 0; field < result.size(); ++field) {
        const std::size_t split = line.find('|', start);
        if (field + 1 == result.size()) {
            if (split != std::string_view::npos) {
                ok = false;
                return result;
            }
            result[field] = line.substr(start);
        } else {
            if (split == std::string_view::npos) {
                ok = false;
                return result;
            }
            result[field] = line.substr(start, split - start);
            start = split + 1;
        }
    }
    ok = true;
    return result;
}

bool parseMeasurement(const std::array<std::string_view, 13>& parts, std::size_t index,
                      Measurement& measurement) {
    const auto codec = parts[index];
    const auto input = parts[index + 1];
    const auto output = parts[index + 2];
    const auto elapsed = parts[index + 3];
    if (codec == "-") return input == "-" && output == "-" && elapsed == "-";
    if (!validCodec(codec)) return false;
    measurement.codec = codec;
    measurement.available = true;
    return parseUnsigned(input, measurement.inputBytes) &&
           parseUnsigned(output, measurement.outputBytes) &&
           parseUnsigned(elapsed, measurement.elapsedMicroseconds);
}

bool parseRecord(std::string_view line, Record& record) {
    if (line.size() > maxRecordLength) return false;
    bool fieldsOk = false;
    const auto part = fields(line, fieldsOk);
    if (!fieldsOk || part[0] != "v2" || !validTimestamp(part[1]) ||
        !validAction(part[2]) || (part[3] != "ok" && part[3] != "fail")) {
        return false;
    }
    record.timestamp = part[1];
    record.action = part[2];
    record.success = part[3] == "ok";
    if (!parseUnsigned(part[4], record.durationMicroseconds) ||
        !parseMeasurement(part, 5, record.first) || !parseMeasurement(part, 9, record.second)) {
        return false;
    }
    if (record.second.available && record.action != "compare") return false;
    return true;
}

std::string measurementFields(const Measurement& measurement) {
    if (!measurement.available) return "-|-|-|-";
    if (!validCodec(measurement.codec)) return {};
    return measurement.codec + "|" + std::to_string(measurement.inputBytes) + "|" +
           std::to_string(measurement.outputBytes) + "|" +
           std::to_string(measurement.elapsedMicroseconds);
}

bool writeAll(int fd, std::string_view data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t written = write(fd, data.data() + offset, data.size() - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

class RecentList {
    struct Node {
        explicit Node(const Record& value) : record(value) {}
        Record record;
        Node* previous = nullptr;
        std::unique_ptr<Node> next;
    };

public:
    explicit RecentList(std::size_t capacity) : capacity_(std::min(capacity, historyLimit)) {}

    void append(const Record& record) {
        if (capacity_ == 0) return;
        auto node = std::make_unique<Node>(record);
        Node* raw = node.get();
        raw->previous = tail_;
        if (tail_) tail_->next = std::move(node);
        else head_ = std::move(node);
        tail_ = raw;
        ++size_;
        if (size_ > capacity_) {
            head_ = std::move(head_->next);
            --size_;
            if (head_) head_->previous = nullptr;
            else tail_ = nullptr;
        }
    }

    std::vector<Record> newestFirst() const {
        std::vector<Record> records;
        records.reserve(size_);
        for (const Node* node = tail_; node; node = node->previous) records.push_back(node->record);
        return records;
    }

private:
    std::size_t capacity_;
    std::size_t size_ = 0;
    std::unique_ptr<Node> head_;
    Node* tail_ = nullptr;
};

bool readFile(const std::string& path, const std::function<void(const Record&)>& visitor,
              ReadStatus& status, std::string& error) {
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd;
    do { fd = open(path.c_str(), flags); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ENOENT) return true;
        error = errno == ELOOP ? "Activity log must not be a symbolic link" :
                "Cannot read activity log";
        return false;
    }
    struct stat metadata{};
    if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode)) {
        close(fd);
        error = "Activity log is not a regular file";
        return false;
    }
    if (metadata.st_size < 0 || static_cast<std::uint64_t>(metadata.st_size) > maxLogBytes) {
        close(fd);
        error = "Activity log exceeds the 16 MiB read limit";
        return false;
    }

    std::string row;
    row.reserve(maxRecordLength + 1);
    bool oversized = false;
    std::array<char, 4096> buffer{};
    std::uint64_t total = 0;
    bool failed = false;
    for (;;) {
        const ssize_t count = read(fd, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { failed = true; break; }
        if (count == 0) break;
        total += static_cast<std::uint64_t>(count);
        if (total > maxLogBytes) { failed = true; break; }
        for (ssize_t i = 0; i < count; ++i) {
            const char character = buffer[static_cast<std::size_t>(i)];
            if (character == '\n') {
                if (!oversized) {
                    Record record;
                    if (parseRecord(row, record)) {
                        ++status.recordsSeen;
                        visitor(record);
                    } else {
                        ++status.malformedRows;
                    }
                } else {
                    ++status.malformedRows;
                }
                row.clear();
                oversized = false;
            } else if (!oversized) {
                if (row.size() == maxRecordLength) oversized = true;
                else row.push_back(character);
            }
        }
    }
    if (!row.empty() || oversized) {
        if (!oversized) {
            Record record;
            if (parseRecord(row, record)) {
                ++status.recordsSeen;
                visitor(record);
            } else {
                ++status.malformedRows;
            }
        } else {
            ++status.malformedRows;
        }
    }
    close(fd);
    if (failed) {
        error = total > maxLogBytes ? "Activity log grew beyond the 16 MiB read limit" :
                                     "Could not read activity log";
        return false;
    }
    return true;
}
} // namespace

std::string defaultLogPath() {
    const char* stateHome = std::getenv("XDG_STATE_HOME");
    if (stateHome && stateHome[0] == '/') {
        return (std::filesystem::path(stateHome) / "dsa-project" / "activity.log").string();
    }
    const char* home = std::getenv("HOME");
    if (!home || home[0] != '/') return {};
    return (std::filesystem::path(home) / ".local" / "state" / "dsa-project" /
            "activity.log").string();
}

bool appendRecord(const std::string& path, const Record& record, std::string& error) {
    error.clear();
    if (path.empty() || !validAction(record.action) ||
        (record.second.available && record.action != "compare")) {
        error = "Invalid activity record";
        return false;
    }
    std::string timestamp = record.timestamp.empty() ? nowUtc() : record.timestamp;
    if (!validTimestamp(timestamp)) {
        error = "Invalid activity timestamp";
        return false;
    }
    const std::string first = measurementFields(record.first);
    const std::string second = measurementFields(record.second);
    if (first.empty() || second.empty()) {
        error = "Invalid activity measurement";
        return false;
    }
    std::string row = "v2|" + timestamp + "|" + record.action +
        (record.success ? "|ok|" : "|fail|") +
        std::to_string(record.durationMicroseconds) + "|" + first + "|" + second + "\n";
    if (row.size() > maxRecordLength) {
        error = "Activity record is too long";
        return false;
    }

    const std::filesystem::path filePath(path);
    std::error_code filesystemError;
    const std::filesystem::path parent = filePath.parent_path().empty() ?
                                         std::filesystem::path(".") : filePath.parent_path();
    std::filesystem::create_directories(parent, filesystemError);
    if (filesystemError) {
        error = "Cannot create activity log directory";
        return false;
    }
    int flags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd;
    do { fd = open(path.c_str(), flags, 0600); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        error = errno == ELOOP ? "Activity log must not be a symbolic link" :
                "Cannot open activity log for writing";
        return false;
    }
    bool ok = false;
    if (flock(fd, LOCK_EX) == 0) {
        struct stat metadata{};
        if (fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_size >= 0 &&
            static_cast<std::uint64_t>(metadata.st_size) <= maxLogBytes &&
            row.size() <= maxLogBytes - static_cast<std::uint64_t>(metadata.st_size)) {
            if (fchmod(fd, 0600) == 0) ok = writeAll(fd, row);
            else error = "Cannot secure activity log permissions";
        } else {
            error = "Activity log is invalid or has reached the 16 MiB size limit";
        }
        flock(fd, LOCK_UN);
    }
    if (!ok && error.empty()) error = "Could not append activity log record";
    close(fd);
    return ok;
}

bool forEachRecord(const std::string& path, const std::function<void(const Record&)>& visitor,
                   ReadStatus& status, std::string& error) {
    status = {};
    error.clear();
    return readFile(path, visitor, status, error);
}

HistoryResult readHistory(const std::string& path, std::size_t capacity) {
    HistoryResult result;
    RecentList recent(capacity);
    ReadStatus status;
    if (!forEachRecord(path, [&recent](const Record& record) { recent.append(record); },
                       status, result.error)) {
        return result;
    }
    result.newestFirst = recent.newestFirst();
    result.malformedRows = status.malformedRows;
    return result;
}

std::string formatRecord(const Record& record) {
    std::ostringstream output;
    output << record.timestamp << "  " << record.action << "  "
           << (record.success ? "success" : "failed") << "  total "
           << (static_cast<double>(record.durationMicroseconds) / 1000.0) << " ms";
    const auto printMeasurement = [&output](const Measurement& measurement) {
        if (!measurement.available) return;
        output << "  " << measurement.codec << " " << measurement.inputBytes
               << " -> " << measurement.outputBytes << " bytes, "
               << (static_cast<double>(measurement.elapsedMicroseconds) / 1000.0) << " ms";
    };
    printMeasurement(record.first);
    printMeasurement(record.second);
    return output.str();
}

} // namespace activity
