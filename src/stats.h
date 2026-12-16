#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace stats {

struct RankedSavings {
    std::int64_t bytesSaved = 0;
    std::size_t runs = 0;
};

class AvlTree {
public:
    AvlTree();
    ~AvlTree();
    AvlTree(AvlTree&&) noexcept;
    AvlTree& operator=(AvlTree&&) noexcept;
    AvlTree(const AvlTree&) = delete;
    AvlTree& operator=(const AvlTree&) = delete;

    void insert(std::int64_t bytesSaved);
    std::vector<RankedSavings> top(std::size_t limit) const;
    std::optional<std::int64_t> rootKey() const;
    int height() const;
    bool balanced() const;

private:
    struct Node;
    std::unique_ptr<Node> root_;
};

struct CodecSummary {
    std::string codec;
    std::uint64_t successfulRuns = 0;
    std::uint64_t inputBytes = 0;
    std::uint64_t outputBytes = 0;
    std::uint64_t compressionMicroseconds = 0;
};

struct StatsResult {
    bool ok = true;
    std::string error;
    std::size_t recordsSeen = 0;
    std::size_t malformedRows = 0;
    std::size_t invalidSavingsRows = 0;
    std::map<std::string, std::uint64_t> failuresByAction;
    std::vector<CodecSummary> codecs;
    std::vector<RankedSavings> topSavings;
};

StatsResult readStats(const std::string& logPath, std::size_t topCount = 3);
std::string formatStats(const StatsResult& result);

} // namespace stats
