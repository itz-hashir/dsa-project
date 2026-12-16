#include "log.h"
#include "stats.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

struct TempDirectory {
    std::filesystem::path path;
    TempDirectory() {
        std::string pattern = (std::filesystem::temp_directory_path() / "dsa-stats-XXXXXX").string();
        std::vector<char> writable(pattern.begin(), pattern.end());
        writable.push_back('\0');
        char* made = mkdtemp(writable.data());
        if (!made) throw std::runtime_error("could not create stats test directory");
        path = made;
    }
    ~TempDirectory() { std::error_code error; std::filesystem::remove_all(path, error); }
};

activity::Record compressRecord(const std::string& codec, std::uint64_t input,
                               std::uint64_t output, std::uint64_t microseconds,
                               bool success = true) {
    activity::Record record;
    record.action = "compress";
    record.success = success;
    record.first = {codec, input, output, microseconds, true};
    return record;
}

void rotationsKeepTheTreeBalanced() {
    const std::vector<std::vector<std::int64_t>> cases{
        {30, 20, 10}, {10, 20, 30}, {30, 10, 20}, {10, 30, 20}};
    for (const auto& values : cases) {
        stats::AvlTree tree;
        for (const auto value : values) {
            tree.insert(value);
            check(tree.balanced(), "AVL balance or stored height was wrong after insertion");
        }
        check(tree.rootKey() && *tree.rootKey() == 20, "rotation should leave 20 at the root");
        check(tree.height() == 2, "three-key AVL tree should have height two");
    }
}

void duplicateAndNegativeKeysAreRetained() {
    stats::AvlTree tree;
    for (const auto value : {10, -10, 30, 20, 10, 0, -10}) {
        tree.insert(value);
        check(tree.balanced(), "tree became unbalanced while inserting varied keys");
    }
    const auto ranked = tree.top(10);
    check(ranked.size() == 5, "tree should return each distinct key once");
    check(ranked[0].bytesSaved == 30 && ranked[1].bytesSaved == 20 && ranked[2].bytesSaved == 10,
          "tree should return keys in descending order");
    check(ranked[2].runs == 2 && ranked[4].bytesSaved == -10 && ranked[4].runs == 2,
          "tree should count duplicate and negative savings");
    check(tree.top(3).size() == 3 && tree.top(0).empty(), "top limit should be respected");
    check(!stats::AvlTree{}.rootKey(), "empty tree should not have a root");
}

void statsSummarizeSuccessfulCompressionOnly() {
    TempDirectory temporary;
    const auto logPath = (temporary.path / "activity.log").string();
    std::string error;
    auto add = [&](const activity::Record& record) {
        check(activity::appendRecord(logPath, record, error), "could not write stats fixture: " + error);
    };
    add(compressRecord("huffman", 1000, 250, 500000));
    add(compressRecord("huffman", 30, 40, 100000));
    add(compressRecord("lz77", 200, 100, 2000000));
    add(compressRecord("huffman", 500, 0, 500000));
    add(compressRecord("lz77", 1, 1, 1000));
    activity::Record comparison;
    comparison.action = "compare";
    comparison.success = true;
    comparison.first = {"huffman", 100, 120, 1000, true};
    comparison.second = {"lz77", 100, 70, 1200, true};
    add(comparison);
    add(compressRecord("lz77", 900, 100, 200000, false));
    activity::Record failedRestore;
    failedRestore.action = "decompress";
    failedRestore.success = false;
    add(failedRestore);

    const auto result = stats::readStats(logPath, 5);
    check(result.ok && result.recordsSeen == 8, "stats should read each valid log record");
    check(result.codecs.size() == 2, "stats should group the two supported codecs");
    const auto huffman = std::find_if(result.codecs.begin(), result.codecs.end(),
                                      [](const auto& value) { return value.codec == "huffman"; });
    const auto lz77 = std::find_if(result.codecs.begin(), result.codecs.end(),
                                   [](const auto& value) { return value.codec == "lz77"; });
    check(huffman != result.codecs.end() && huffman->successfulRuns == 3 &&
              huffman->inputBytes == 1530 && huffman->outputBytes == 290,
          "Huffman aggregates should include only successful compress commands");
    check(lz77 != result.codecs.end() && lz77->successfulRuns == 2 &&
              lz77->inputBytes == 201 && lz77->outputBytes == 101,
          "LZ77 aggregates should include only successful compress commands");
    check(result.topSavings.size() == 5 && result.topSavings[0].bytesSaved == 750 &&
              result.topSavings[1].bytesSaved == 500 && result.topSavings[2].bytesSaved == 100 &&
              result.topSavings[3].bytesSaved == 0 && result.topSavings[4].bytesSaved == -10,
          "ranked savings should include compress results and retain negative savings");
    check(result.failuresByAction.at("compress") == 1 && result.failuresByAction.at("decompress") == 1,
          "failed actions should be counted separately by command");
    const std::string report = stats::formatStats(result);
    check(report.find("size ratio 18.95%") != std::string::npos,
          "report should include the aggregate Huffman size ratio");
    check(report.find("-10 bytes") != std::string::npos && report.find("Failed actions:") != std::string::npos,
          "report should show negative savings and failures");
}

void emptyLogHasClearOutput() {
    TempDirectory temporary;
    const auto result = stats::readStats((temporary.path / "missing.log").string());
    check(result.ok && result.codecs.empty() && result.topSavings.empty(),
          "a missing history file should produce empty stats");
    check(stats::formatStats(result).find("No successful compress commands recorded.") != std::string::npos,
          "empty stats should explain that no runs were recorded");
}

void emptyInputHasUnavailableSpeed() {
    TempDirectory temporary;
    std::string error;
    check(activity::appendRecord((temporary.path / "activity.log").string(),
                                 compressRecord("huffman", 0, 38, 100000), error),
          "could not record empty-input compression: " + error);
    const auto result = stats::readStats((temporary.path / "activity.log").string());
    const auto report = stats::formatStats(result);
    check(report.find("size ratio n/a, savings n/a") != std::string::npos &&
              report.find("speed n/a") != std::string::npos,
          "empty input should not produce a numeric ratio or speed");
}

} // namespace

int main() {
    try {
        rotationsKeepTheTreeBalanced();
        duplicateAndNegativeKeysAreRetained();
        statsSummarizeSuccessfulCompressionOnly();
        emptyLogHasClearOutput();
        emptyInputHasUnavailableSpeed();
        std::cout << "stats tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
