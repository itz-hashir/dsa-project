#include "stats.h"

#include "log.h"

#include <algorithm>
#include <iomanip>
#include <limits>
#include <sstream>
#include <utility>

namespace stats {

struct AvlTree::Node {
    explicit Node(std::int64_t value) : key(value) {}

    std::int64_t key;
    std::size_t count = 1;
    int height = 1;
    std::unique_ptr<Node> left;
    std::unique_ptr<Node> right;
};

AvlTree::AvlTree() = default;
AvlTree::~AvlTree() = default;
AvlTree::AvlTree(AvlTree&&) noexcept = default;
AvlTree& AvlTree::operator=(AvlTree&&) noexcept = default;

void AvlTree::insert(std::int64_t bytesSaved) {
    const auto nodeHeight = [](const std::unique_ptr<Node>& node) {
        return node ? node->height : 0;
    };
    const auto updateHeight = [&nodeHeight](Node& node) {
        node.height = 1 + std::max(nodeHeight(node.left), nodeHeight(node.right));
    };
    const auto rotateRight = [&updateHeight](std::unique_ptr<Node> root) {
        auto pivot = std::move(root->left);
        root->left = std::move(pivot->right);
        updateHeight(*root);
        pivot->right = std::move(root);
        updateHeight(*pivot);
        return pivot;
    };
    const auto rotateLeft = [&updateHeight](std::unique_ptr<Node> root) {
        auto pivot = std::move(root->right);
        root->right = std::move(pivot->left);
        updateHeight(*root);
        pivot->left = std::move(root);
        updateHeight(*pivot);
        return pivot;
    };

    const auto add = [&](auto&& self, std::unique_ptr<Node> node) -> std::unique_ptr<Node> {
        if (!node) return std::make_unique<Node>(bytesSaved);
        if (bytesSaved < node->key) {
            node->left = self(self, std::move(node->left));
        } else if (bytesSaved > node->key) {
            node->right = self(self, std::move(node->right));
        } else {
            ++node->count;
            return node;
        }

        updateHeight(*node);
        const int balance = nodeHeight(node->left) - nodeHeight(node->right);
        if (balance > 1) {
            if (bytesSaved > node->left->key) node->left = rotateLeft(std::move(node->left));
            return rotateRight(std::move(node));
        }
        if (balance < -1) {
            if (bytesSaved < node->right->key) node->right = rotateRight(std::move(node->right));
            return rotateLeft(std::move(node));
        }
        return node;
    };
    root_ = add(add, std::move(root_));
}

std::vector<RankedSavings> AvlTree::top(std::size_t limit) const {
    std::vector<RankedSavings> result;
    result.reserve(std::min<std::size_t>(limit, 64));
    const auto visit = [&result, limit](auto&& self, const Node* node) -> void {
        if (!node || result.size() >= limit) return;
        self(self, node->right.get());
        if (result.size() < limit) result.push_back({node->key, node->count});
        if (result.size() < limit) self(self, node->left.get());
    };
    visit(visit, root_.get());
    return result;
}

std::optional<std::int64_t> AvlTree::rootKey() const {
    if (!root_) return std::nullopt;
    return root_->key;
}

int AvlTree::height() const { return root_ ? root_->height : 0; }

bool AvlTree::balanced() const {
    const auto check = [](auto&& self, const Node* node) -> std::pair<bool, int> {
        if (!node) return {true, 0};
        const auto left = self(self, node->left.get());
        const auto right = self(self, node->right.get());
        const int expectedHeight = 1 + std::max(left.second, right.second);
        const int difference = left.second - right.second;
        return {left.first && right.first && node->height == expectedHeight &&
                    difference >= -1 && difference <= 1,
                expectedHeight};
    };
    return check(check, root_.get()).first;
}

namespace {

bool checkedAdd(std::uint64_t left, std::uint64_t right, std::uint64_t& result) {
    if (right > std::numeric_limits<std::uint64_t>::max() - left) return false;
    result = left + right;
    return true;
}

bool savingsKey(const activity::Measurement& measurement, std::int64_t& key) {
    constexpr auto max = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    if (measurement.inputBytes >= measurement.outputBytes) {
        const auto amount = measurement.inputBytes - measurement.outputBytes;
        if (amount > max) return false;
        key = static_cast<std::int64_t>(amount);
        return true;
    }
    const auto amount = measurement.outputBytes - measurement.inputBytes;
    if (amount > max + 1) return false;
    if (amount == max + 1) {
        key = std::numeric_limits<std::int64_t>::min();
        return true;
    }
    key = -static_cast<std::int64_t>(amount);
    return true;
}

void printMetric(std::ostringstream& out, const CodecSummary& codec) {
    out << codec.codec << ": " << codec.successfulRuns << " successful compressions, ";
    if (codec.inputBytes == 0) {
        out << "size ratio n/a, savings n/a";
    } else {
        const long double ratio = 100.0L * static_cast<long double>(codec.outputBytes) /
                                  static_cast<long double>(codec.inputBytes);
        const long double saved = static_cast<long double>(codec.inputBytes) -
                                  static_cast<long double>(codec.outputBytes);
        const long double savingPercent = 100.0L * saved /
                                          static_cast<long double>(codec.inputBytes);
        out << "size ratio " << std::fixed << std::setprecision(2) << ratio
            << "%, savings " << std::setprecision(0) << saved << " bytes ("
            << std::setprecision(2) << savingPercent << "%)";
    }
    out << ", speed ";
    if (codec.inputBytes == 0 || codec.compressionMicroseconds == 0) {
        out << "n/a";
    } else {
        const long double seconds = static_cast<long double>(codec.compressionMicroseconds) / 1000000.0L;
        const long double mib = static_cast<long double>(codec.inputBytes) / (1024.0L * 1024.0L);
        out << std::fixed << std::setprecision(2) << mib / seconds << " MiB/s";
    }
    out << '\n';
}

} // namespace

StatsResult readStats(const std::string& logPath, std::size_t topCount) {
    StatsResult result;
    std::map<std::string, CodecSummary> codecs;
    AvlTree savings;
    activity::ReadStatus readStatus;
    std::string readError;
    result.ok = activity::forEachRecord(logPath, [&](const activity::Record& record) {
        if (!record.success) {
            ++result.failuresByAction[record.action];
            return;
        }
        if (record.action != "compress") return;

        const auto includeMeasurement = [&](const activity::Measurement& measurement) {
            if (!measurement.available ||
                (measurement.codec != "huffman" && measurement.codec != "lz77")) {
                ++result.invalidSavingsRows;
                return;
            }

            std::int64_t key = 0;
            const auto found = codecs.find(measurement.codec);
            const CodecSummary previous = found == codecs.end() ? CodecSummary{} : found->second;
            std::uint64_t nextRuns = 0;
            std::uint64_t nextInput = 0;
            std::uint64_t nextOutput = 0;
            std::uint64_t nextTime = 0;
            if (!savingsKey(measurement, key) ||
                !checkedAdd(previous.successfulRuns, 1, nextRuns) ||
                !checkedAdd(previous.inputBytes, measurement.inputBytes, nextInput) ||
                !checkedAdd(previous.outputBytes, measurement.outputBytes, nextOutput) ||
                !checkedAdd(previous.compressionMicroseconds, measurement.elapsedMicroseconds, nextTime)) {
                ++result.invalidSavingsRows;
                return;
            }
            auto& summary = codecs[measurement.codec];
            summary.codec = measurement.codec;
            summary.successfulRuns = nextRuns;
            summary.inputBytes = nextInput;
            summary.outputBytes = nextOutput;
            summary.compressionMicroseconds = nextTime;
            savings.insert(key);
        };
        includeMeasurement(record.first);
    }, readStatus, readError);
    result.error = std::move(readError);
    result.recordsSeen = readStatus.recordsSeen;
    result.malformedRows = readStatus.malformedRows;
    if (!result.ok) return result;

    for (auto& item : codecs) result.codecs.push_back(std::move(item.second));
    result.topSavings = savings.top(topCount);
    return result;
}

std::string formatStats(const StatsResult& result) {
    std::ostringstream out;
    out << "Compression stats\n";
    if (!result.ok) {
        out << "Cannot read activity log: " << result.error << '\n';
        return out.str();
    }
    if (result.codecs.empty()) {
        out << "No successful compress commands recorded.\n";
    } else {
        for (const auto& codec : result.codecs) printMetric(out, codec);
    }

    out << "Top savings (original bytes minus archive bytes):\n";
    if (result.topSavings.empty()) {
        out << "  none\n";
    } else {
        for (const auto& item : result.topSavings) {
            out << "  " << item.bytesSaved << " bytes: " << item.runs << " run(s)\n";
        }
    }
    if (result.failuresByAction.empty()) {
        out << "Failed actions: 0\n";
    } else {
        out << "Failed actions:\n";
        for (const auto& item : result.failuresByAction) {
            out << "  " << item.first << ": " << item.second << '\n';
        }
    }
    if (result.malformedRows != 0) {
        out << "Unreadable log rows: " << result.malformedRows << '\n';
    }
    if (result.invalidSavingsRows != 0) {
        out << "Invalid compression records: " << result.invalidSavingsRows << '\n';
    }
    return out.str();
}

} // namespace stats
