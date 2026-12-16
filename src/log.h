#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace activity {

struct Measurement {
    std::string codec;
    std::uint64_t inputBytes = 0;
    std::uint64_t outputBytes = 0;
    std::uint64_t elapsedMicroseconds = 0;
    bool available = false;
};

struct Record {
    std::string timestamp;
    std::string action;
    bool success = false;
    std::uint64_t durationMicroseconds = 0;
    Measurement first;
    Measurement second;
};

struct ReadStatus {
    std::size_t recordsSeen = 0;
    std::size_t malformedRows = 0;
};

struct HistoryResult {
    std::vector<Record> newestFirst;
    std::size_t malformedRows = 0;
    std::string error;
};

constexpr std::size_t historyLimit = 20;
constexpr std::uint64_t maxLogBytes = 16 * 1024 * 1024;

std::string defaultLogPath();
bool appendRecord(const std::string& path, const Record& record, std::string& error);
bool forEachRecord(const std::string& path, const std::function<void(const Record&)>& visitor,
                   ReadStatus& status, std::string& error);
HistoryResult readHistory(const std::string& path, std::size_t capacity = historyLimit);
std::string formatRecord(const Record& record);

} // namespace activity
