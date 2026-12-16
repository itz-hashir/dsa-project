#include "log.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

struct TempDir {
    TempDir() {
        char pattern[] = "/tmp/dsa-log-test-XXXXXX";
        char* result = mkdtemp(pattern);
        if (!result) throw std::runtime_error("could not create test directory");
        path = result;
    }
    ~TempDir() { std::filesystem::remove_all(path); }
    std::string path;
};

activity::Record compressRecord(std::uint64_t index) {
    activity::Record record;
    record.action = "compress";
    record.success = index % 2 == 0;
    record.durationMicroseconds = index * 250;
    record.first.codec = index % 2 == 0 ? "huffman" : "lz77";
    record.first.inputBytes = index;
    record.first.outputBytes = index + 2;
    record.first.elapsedMicroseconds = index * 100;
    record.first.available = true;
    return record;
}
}

int main() {
    try {
        TempDir directory;
        const std::string path = directory.path + "/state/activity.log";
        auto empty = activity::readHistory(path);
        require(empty.error.empty() && empty.newestFirst.empty(), "missing log should read as empty");

        for (std::uint64_t i = 0; i < 22; ++i) {
            std::string error;
            require(activity::appendRecord(path, compressRecord(i), error),
                    "valid activity record was not appended");
            require(error.empty(), "successful append returned an error");
        }

        struct stat metadata{};
        require(stat(path.c_str(), &metadata) == 0, "activity log was not created");
        require((metadata.st_mode & 0777) == 0600, "activity log permissions are not private");

        auto history = activity::readHistory(path);
        require(history.error.empty(), "history read failed");
        require(history.newestFirst.size() == activity::historyLimit,
                "history did not enforce its 20-record capacity");
        require(history.newestFirst.front().first.inputBytes == 21,
                "history did not start with the newest row");
        require(history.newestFirst.front().durationMicroseconds == 5250,
                "total command duration did not survive disk round trip");
        require(history.newestFirst.back().first.inputBytes == 2,
                "history did not evict the oldest two rows");
        require(history.newestFirst.front().timestamp.size() == 20,
                "append did not supply a UTC timestamp");
        const std::string formatted = activity::formatRecord(history.newestFirst.front());
        require(formatted.find("lz77") != std::string::npos &&
                formatted.find("total 5.25 ms") != std::string::npos,
                "formatted history omitted the codec or total duration");

        activity::Record comparison;
        comparison.action = "compare";
        comparison.success = true;
        comparison.durationMicroseconds = 9000;
        comparison.first = {"huffman", 7, 23, 12, true};
        comparison.second = {"lz77", 7, 16, 9, true};
        std::string error;
        require(activity::appendRecord(path, comparison, error), "comparison row append failed");
        activity::ReadStatus status;
        error.clear();
        std::size_t visited = 0;
        require(activity::forEachRecord(path, [&visited, &comparison](const activity::Record& record) {
                    ++visited;
                    if (record.action == "compare") {
                        require(record.first.codec == comparison.first.codec &&
                                record.second.codec == comparison.second.codec &&
                                record.first.outputBytes == 23 && record.second.outputBytes == 16,
                                "comparison measurements changed on disk");
                    }
                }, status, error), "record stream read failed");
        require(error.empty() && visited == 23 && status.recordsSeen == 23,
                "stream did not return every valid record");

        activity::Record invalidCommand;
        invalidCommand.action = "invalid";
        invalidCommand.durationMicroseconds = 1234;
        require(activity::appendRecord(path, invalidCommand, error),
                "invalid command with no codec measurement was not logged");
        status = {};
        visited = 0;
        require(activity::forEachRecord(path, [&visited](const activity::Record& record) {
                    if (record.action == "invalid") {
                        require(!record.first.available && !record.second.available &&
                                record.durationMicroseconds == 1234,
                                "measurement-free invalid action did not retain duration");
                    }
                    ++visited;
                }, status, error), "measurement-free record read failed");
        require(visited == 24 && status.recordsSeen == 24,
                "measurement-free record was omitted");

        {
            std::ofstream output(path, std::ios::app);
            output << "v1|2026-12-16T00:00:00Z|compress|ok|-|-|-|-|-|-|-|-\n";
            output << "bad|row\n";
        }
        history = activity::readHistory(path, 3);
        require(history.error.empty() && history.malformedRows == 2,
                "malformed and unsupported-version rows were not reported");
        require(history.newestFirst.size() == 3 && history.newestFirst.front().action == "invalid",
                "small history view did not retain newest-first order");

        std::string raw;
        {
            std::ifstream input(path);
            raw.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
        }
        require(raw.find("v2|") != std::string::npos && raw.find("v1|") != std::string::npos &&
                raw.find(directory.path) == std::string::npos && raw.find("password") == std::string::npos,
                "activity log versioning or data minimization failed");

        const std::string directoryPath = directory.path + "/not-a-file";
        require(mkdir(directoryPath.c_str(), 0700) == 0, "could not create append-error fixture");
        require(!activity::appendRecord(directoryPath, compressRecord(1), error) && !error.empty(),
                "append failure was not surfaced");
        history = activity::readHistory(directoryPath);
        require(!history.error.empty(), "read failure was not surfaced");

        std::cout << "Activity log tests passed" << std::endl;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
