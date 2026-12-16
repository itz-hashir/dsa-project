#include "huffman.h"
#include "integrity.h"
#include "log.h"
#include "lz77.h"
#include "protection.h"
#include "scan.h"
#include "stats.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <openssl/crypto.h>
#include <csignal>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/select.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>
#include <utility>

using huffman::Bytes;

Bytes readFile(const char* path, std::uint64_t limit) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const std::streamoff size = file.tellg();
    if (size < 0) {
        throw std::runtime_error("Cannot open input file");
    }
    const auto length = static_cast<std::uint64_t>(size);
    if (length > limit || length > Bytes{}.max_size()) {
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

Bytes readArchive(const char* path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const std::streamoff size = file.tellg();
    if (size < 4) {
        throw std::runtime_error("Invalid archive header");
    }
    const auto length = static_cast<std::uint64_t>(size);
    file.seekg(0);
    char magic[4];
    if (!file.read(magic, sizeof(magic))) {
        throw std::runtime_error("Cannot read archive header");
    }
    std::uint64_t limit = 0;
    const std::string format(magic, sizeof(magic));
    if (format == "HUF2") {
        limit = huffman::maxArchiveSize;
    } else if (format == "LZ01") {
        limit = lz77::maxArchiveSize;
    } else if (format == "CHK1") {
        limit = lz77::maxArchiveSize + integrity::headerSize;
    } else if (format == "GCM1") {
        limit = protection::maxArchiveSize;
        std::array<std::uint8_t, protection::headerSize> header{};
        for (std::size_t i = 0; i < sizeof(magic); ++i) {
            header[i] = static_cast<std::uint8_t>(magic[i]);
        }
        if (length < protection::headerSize + protection::tagSize ||
            !file.read(reinterpret_cast<char*>(header.data() + sizeof(magic)),
                       static_cast<std::streamsize>(protection::headerSize - sizeof(magic))) ||
            !protection::validateHeader(header.data(), header.size(), length)) {
            throw std::runtime_error("Invalid GCM1 archive header or length");
        }
    } else {
        throw std::runtime_error("Unsupported archive format");
    }
    if (length > limit || length > Bytes{}.max_size()) {
        throw std::runtime_error("Input too large");
    }
    Bytes data(size);
    file.seekg(0);
    if (size && !file.read(reinterpret_cast<char*>(data.data()), size)) {
        throw std::runtime_error("Cannot read archive");
    }
    return data;
}

struct Password {
    std::array<unsigned char, protection::maxPasswordSize> bytes{};
    std::size_t size = 0;

    Password() = default;
    Password(const Password&) = delete;
    Password& operator=(const Password&) = delete;
    Password(Password&& other) noexcept : bytes(other.bytes), size(other.size) {
        OPENSSL_cleanse(other.bytes.data(), other.bytes.size());
        other.size = 0;
    }
    ~Password() { OPENSSL_cleanse(bytes.data(), bytes.size()); }

    std::string_view view() const {
        return {reinterpret_cast<const char*>(bytes.data()), size};
    }
};

class TerminalEchoGuard {
public:
    TerminalEchoGuard() {
        fd_ = open("/dev/tty", O_RDWR | O_NONBLOCK);
        if (fd_ < 0 || tcgetattr(fd_, &original_) != 0) {
            if (fd_ >= 0) close(fd_);
            fd_ = -1;
            throw std::runtime_error("A terminal is required for password entry");
        }
        termios hidden = original_;
        hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
        if (tcsetattr(fd_, TCSAFLUSH, &hidden) != 0) {
            close(fd_);
            fd_ = -1;
            throw std::runtime_error("Could not disable terminal echo");
        }
        active_ = true;
    }

    TerminalEchoGuard(const TerminalEchoGuard&) = delete;
    TerminalEchoGuard& operator=(const TerminalEchoGuard&) = delete;

    ~TerminalEchoGuard() {
        if (active_) tcsetattr(fd_, TCSAFLUSH, &original_);
        if (fd_ >= 0) close(fd_);
    }

    int fd() const { return fd_; }

    void restore() {
        if (active_ && tcsetattr(fd_, TCSAFLUSH, &original_) != 0) {
            throw std::runtime_error("Could not restore terminal settings");
        }
        active_ = false;
    }

private:
    int fd_ = -1;
    termios original_{};
    bool active_ = false;
};

volatile std::sig_atomic_t pendingPromptSignal = 0;

void recordPromptSignal(int signalNumber) {
    pendingPromptSignal = signalNumber;
}

class PromptSignalGuard {
public:
    PromptSignalGuard() {
        sigemptyset(&watched_);
        for (int signalNumber : signals_) sigaddset(&watched_, signalNumber);
        if (sigprocmask(SIG_BLOCK, &watched_, &originalMask_) != 0) {
            throw std::runtime_error("Could not protect password prompt signal setup");
        }
        masked_ = true;
        pendingPromptSignal = 0;
        struct sigaction action{};
        action.sa_handler = recordPromptSignal;
        sigemptyset(&action.sa_mask);
        action.sa_flags = 0;
        for (; installed_ < signals_.size(); ++installed_) {
            if (sigaction(signals_[installed_], &action, &old_[installed_]) != 0) {
                restore();
                throw std::runtime_error("Could not install password prompt signal handler");
            }
        }
    }

    PromptSignalGuard(const PromptSignalGuard&) = delete;
    PromptSignalGuard& operator=(const PromptSignalGuard&) = delete;
    ~PromptSignalGuard() { restore(); }

    bool waitForInput(int fd) const {
        for (;;) {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(fd, &readable);
            // pselect unblocks signals atomically with waiting, avoiding a lost interrupt.
            const int ready = pselect(fd + 1, &readable, nullptr, nullptr, nullptr, &originalMask_);
            if (pendingPromptSignal != 0) return false;
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0) throw std::runtime_error("Could not wait for password input");
            return true;
        }
    }

    void deliverPending() {
        const int signalNumber = pendingPromptSignal;
        if (signalNumber != 0) {
            struct sigaction action{};
            action.sa_handler = SIG_DFL;
            sigemptyset(&action.sa_mask);
            // Queue termination while blocked; the terminal is already restored.
            restoreHandlers();
            sigaction(signalNumber, &action, nullptr);
            kill(getpid(), signalNumber);
        }
        restore();
        if (signalNumber != 0) _exit(128 + signalNumber);
    }

private:
    static constexpr std::array<int, 5> signals_{{SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP}};
    std::array<struct sigaction, signals_.size()> old_{};
    std::size_t installed_ = 0;
    sigset_t watched_{};
    sigset_t originalMask_{};
    bool masked_ = false;

    void restoreHandlers() {
        while (installed_ != 0) {
            --installed_;
            sigaction(signals_[installed_], &old_[installed_], nullptr);
        }
    }

    void restore() {
        restoreHandlers();
        if (masked_) {
            masked_ = false;
            sigprocmask(SIG_SETMASK, &originalMask_, nullptr);
        }
    }
};

void writeTerminal(int fd, const char* text, std::size_t size) {
    for (std::size_t offset = 0; offset < size;) {
        const ssize_t count = write(fd, text + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("Could not write password prompt");
        offset += static_cast<std::size_t>(count);
    }
}

Password readPrivatePassword(const char* prompt) {
    PromptSignalGuard signals;
    Password password;
    bool tooLong = false;
    {
        TerminalEchoGuard terminal;
        writeTerminal(terminal.fd(), prompt, std::char_traits<char>::length(prompt));
        for (;;) {
            if (!signals.waitForInput(terminal.fd())) break;
            unsigned char character = 0;
            const ssize_t count = read(terminal.fd(), &character, 1);
            if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count < 0 && errno == EINTR) {
                if (pendingPromptSignal != 0) break;
                continue;
            }
            if (count != 1) throw std::runtime_error("Could not read password");
            if (character == 10 || character == 13) break;
            if (character == 8 || character == 127) {
                if (password.size != 0) {
                    password.bytes[--password.size] = 0;
                }
                continue;
            }
            if (password.size == password.bytes.size()) {
                tooLong = true;
                continue;
            }
            password.bytes[password.size++] = character;
        }
        const char newline = 10;
        writeTerminal(terminal.fd(), &newline, 1);
        terminal.restore();
    }
    signals.deliverPending();
    if (tooLong || password.size == 0) {
        throw std::runtime_error("Password must contain 1 to 1024 bytes");
    }
    return password;
}

bool samePassword(const Password& left, const Password& right) {
    return left.size == right.size &&
           CRYPTO_memcmp(left.bytes.data(), right.bytes.data(), left.size) == 0;
}

struct BytesWiper {
    Bytes& bytes;
    ~BytesWiper() {
        if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};

enum class RestoreAction { CompareDigest, Decode, OpenProtected };

class RestoreActionStack {
public:
    void push(RestoreAction action) {
        if (size_ == actions_.size()) {
            throw std::runtime_error("Restore action limit exceeded");
        }
        actions_[size_++] = action;
    }

    bool empty() const { return size_ == 0; }

    RestoreAction pop() {
        if (empty()) {
            throw std::runtime_error("Restore action stack is empty");
        }
        return actions_[--size_];
    }

private:
    std::array<RestoreAction, 3> actions_{};
    std::size_t size_ = 0;
};

struct RestoreResult {
    Bytes bytes;
    std::string codec;
    bool verified = false;

    RestoreResult() = default;
    RestoreResult(const RestoreResult&) = delete;
    RestoreResult& operator=(const RestoreResult&) = delete;
    RestoreResult(RestoreResult&& other) noexcept
        : bytes(std::move(other.bytes)), codec(std::move(other.codec)), verified(other.verified) {}
    ~RestoreResult() {
        if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};

bool hasMagic(const Bytes& data, const char* magic) {
    return data.size() >= 4 && data[0] == magic[0] && data[1] == magic[1] &&
           data[2] == magic[2] && data[3] == magic[3];
}

RestoreResult restoreArchive(Bytes archive) {
    BytesWiper archiveWiper{archive};
    RestoreActionStack actions;
    if (protection::hasMagic(archive)) {
        actions.push(RestoreAction::CompareDigest);
        actions.push(RestoreAction::Decode);
        actions.push(RestoreAction::OpenProtected);
    } else if (integrity::hasMagic(archive)) {
        actions.push(RestoreAction::CompareDigest);
        actions.push(RestoreAction::Decode);
    } else if (hasMagic(archive, "HUF2") || hasMagic(archive, "LZ01")) {
        actions.push(RestoreAction::Decode);
    } else {
        throw std::runtime_error("Unsupported archive format");
    }

    integrity::Digest expected{};
    bool hasDigest = false;
    RestoreResult result;
    while (!actions.empty()) {
        switch (actions.pop()) {
        case RestoreAction::OpenProtected: {
            Password password = readPrivatePassword("Password: ");
            archive = protection::decrypt(archive, password.view());
            break;
        }
        case RestoreAction::Decode:
            if (integrity::hasMagic(archive)) {
                if (!integrity::unwrap(archive, expected)) {
                    throw std::runtime_error("Invalid CHK1 header");
                }
                hasDigest = true;
                if (integrity::hasMagic(archive)) {
                    throw std::runtime_error("Unexpected nested CHK1 layer");
                }
            }
            if (hasMagic(archive, "HUF2")) {
                result.bytes = huffman::decompress(archive);
                result.codec = "huffman";
            } else if (hasMagic(archive, "LZ01")) {
                result.bytes = lz77::decompress(archive);
                result.codec = "lz77";
            } else {
                throw std::runtime_error("Expected one codec archive");
            }
            break;
        case RestoreAction::CompareDigest:
            if (!hasDigest || !integrity::matches(expected, result.bytes)) {
                throw std::runtime_error("SHA-256 integrity check failed");
            }
            result.verified = true;
            break;
        }
    }
    return result;
}

void printMetrics(const char* name, std::size_t inputSize, std::size_t archiveSize,
                  double compressionSeconds, double decompressionSeconds) {
    std::cout << name << ": " << archiveSize << " bytes, ratio ";
    if (inputSize == 0) {
        std::cout << "n/a";
    } else {
        std::cout << std::fixed << std::setprecision(2)
                  << (100.0 * archiveSize / inputSize) << '%';
    }
    const auto printSpeed = [inputSize](double seconds) {
        if (inputSize == 0 || seconds <= 0) {
            std::cout << "n/a";
            return;
        }
        const double mib = inputSize / (1024.0 * 1024.0);
        std::cout << std::fixed << std::setprecision(2) << (mib / seconds) << " MiB/s";
    };
    std::cout << ", compress ";
    printSpeed(compressionSeconds);
    std::cout << ", decompress ";
    printSpeed(decompressionSeconds);
    std::cout << std::endl;
}

template <typename Compressor, typename Decompressor>
activity::Measurement compareCodec(const char* name, const char* codec, const Bytes& input,
                                   Compressor compress, Decompressor decompress) {
    const auto compressionStart = std::chrono::steady_clock::now();
    const Bytes archive = compress(input);
    const auto compressionEnd = std::chrono::steady_clock::now();
    const auto decompressionStart = std::chrono::steady_clock::now();
    const Bytes restored = decompress(archive);
    const auto decompressionEnd = std::chrono::steady_clock::now();
    if (restored != input) {
        throw std::runtime_error(std::string(name) + " verification failed");
    }
    const double compressionSeconds =
        std::chrono::duration<double>(compressionEnd - compressionStart).count();
    const double decompressionSeconds =
        std::chrono::duration<double>(decompressionEnd - decompressionStart).count();
    printMetrics(name, input.size(), archive.size(), compressionSeconds, decompressionSeconds);
    activity::Measurement measurement;
    measurement.codec = codec;
    measurement.inputBytes = input.size();
    measurement.outputBytes = archive.size();
    measurement.elapsedMicroseconds = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(compressionEnd - compressionStart).count());
    measurement.available = true;
    return measurement;
}

std::pair<activity::Measurement, activity::Measurement> compareFile(const char* path) {
    const Bytes input = readFile(path, huffman::maxInputSize);
    const auto huffmanMeasurement = compareCodec("Huffman", "huffman", input,
                                                  huffman::compress, huffman::decompress);
    const auto lz77Measurement = compareCodec("LZ77", "lz77", input,
                                               lz77::compress, lz77::decompress);
    return {huffmanMeasurement, lz77Measurement};
}

int main(int argc, char* argv[]) {
    const std::string command = argc > 1 ? argv[1] : "";
    const auto commandStart = std::chrono::steady_clock::now();
    activity::Record activityRecord;
    const auto isKnownCommand = [](const std::string& value) {
        return value == "compress" || value == "decompress" || value == "verify" ||
               value == "compare" || value == "scan" || value == "history" ||
               value == "stats";
    };
    activityRecord.action = isKnownCommand(command) ? command : "invalid";
    const auto finishActivity = [&](bool success) {
        activityRecord.success = success;
        activityRecord.durationMicroseconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - commandStart).count());
        try {
            std::string error;
            if (!activity::appendRecord(activity::defaultLogPath(), activityRecord, error)) {
                std::cerr << "Warning: could not write the local activity log." << std::endl;
            }
        } catch (...) {
            std::cerr << "Warning: could not write the local activity log." << std::endl;
        }
    };
    bool lz77Compression = false;
    bool passwordProtection = false;
    std::array<const char*, 2> compressPaths{};
    std::size_t compressPathCount = 0;
    bool compressArgumentsValid = true;
    if (command == "compress") {
        for (int i = 2; i < argc; ++i) {
            const std::string argument(argv[i]);
            if (argument == "--lz77" && !lz77Compression) {
                lz77Compression = true;
            } else if (argument == "--password" && !passwordProtection) {
                passwordProtection = true;
            } else if (argument.rfind("--", 0) == 0 || compressPathCount == compressPaths.size()) {
                compressArgumentsValid = false;
                break;
            } else {
                compressPaths[compressPathCount++] = argv[i];
            }
        }
    }
    if ((command == "scan" && argc != 3) ||
        (command == "compare" && argc != 3) ||
        (command == "verify" && argc != 3) ||
        ((command == "history" || command == "stats") && argc != 2) ||
        (command == "compress" && (!compressArgumentsValid || compressPathCount != 2)) ||
        (command == "decompress" && argc != 4) ||
        (command != "compress" && command != "decompress" && command != "verify" &&
         command != "compare" && command != "scan" && command != "history" &&
         command != "stats")) {
        std::cerr << "Usage: dsa compress [--lz77] [--password] INPUT OUTPUT | decompress INPUT OUTPUT | verify INPUT | compare INPUT | scan INPUT.zip | history | stats" << std::endl;
        finishActivity(false);
        return 2;
    }
    try {
        if (command == "compare") {
            const auto measurements = compareFile(argv[2]);
            activityRecord.first = measurements.first;
            activityRecord.second = measurements.second;
            finishActivity(true);
            return 0;
        }
        if (command == "scan") {
            std::cout << zipscan::formatReport(zipscan::inspectFile(argv[2]));
            finishActivity(true);
            return 0;
        }
        if (command == "history") {
            const auto history = activity::readHistory(activity::defaultLogPath());
            if (!history.error.empty()) throw std::runtime_error(history.error);
            for (const auto& record : history.newestFirst) {
                std::cout << activity::formatRecord(record) << '\n';
            }
            if (history.malformedRows != 0) {
                std::cout << "Unreadable log rows: " << history.malformedRows << '\n';
            }
            finishActivity(true);
            return 0;
        }
        if (command == "stats") {
            const auto result = stats::readStats(activity::defaultLogPath());
            if (!result.ok) throw std::runtime_error(result.error);
            std::cout << stats::formatStats(result);
            finishActivity(true);
            return 0;
        }
        if (command == "compress") {
            const auto inputLimit = passwordProtection ? protection::maxPayloadSize : huffman::maxInputSize;
            Bytes original = readFile(compressPaths[0], inputLimit);
            BytesWiper originalWiper{original};
            const std::size_t originalSize = original.size();
            const auto compressionStart = std::chrono::steady_clock::now();
            Bytes encoded = lz77Compression ? lz77::compress(original) : huffman::compress(original);
            const auto compressionEnd = std::chrono::steady_clock::now();
            BytesWiper encodedWiper{encoded};
            if (passwordProtection && encoded.size() > protection::maxPayloadSize - integrity::headerSize) {
                throw std::runtime_error("Protected archive payload too large");
            }
            Bytes checked = integrity::wrap(std::move(original), std::move(encoded));
            BytesWiper checkedWiper{checked};
            Bytes output;
            if (passwordProtection) {
                Password password = readPrivatePassword("New password: ");
                Password confirmation = readPrivatePassword("Confirm password: ");
                if (!samePassword(password, confirmation)) {
                    throw std::runtime_error("Passwords do not match");
                }
                output = protection::encrypt(std::move(checked), password.view());
            } else {
                output = std::move(checked);
            }
            writeFile(compressPaths[1], output);
            std::cout << originalSize << " bytes -> " << output.size() << " bytes" << std::endl;
            activityRecord.first.codec = lz77Compression ? "lz77" : "huffman";
            activityRecord.first.inputBytes = originalSize;
            activityRecord.first.outputBytes = output.size();
            activityRecord.first.elapsedMicroseconds = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(compressionEnd - compressionStart).count());
            activityRecord.first.available = true;
            finishActivity(true);
            return 0;
        }
        if (command == "verify") {
            Bytes archive = readArchive(argv[2]);
            const std::size_t archiveSize = archive.size();
            RestoreResult restored = restoreArchive(std::move(archive));
            if (!restored.verified) {
                throw std::runtime_error("Archive has no stored digest; integrity is unverified");
            }
            std::cout << "SHA-256 integrity check passed" << std::endl;
            activityRecord.first = {restored.codec, archiveSize, restored.bytes.size(),
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - commandStart).count()), true};
            finishActivity(true);
            return 0;
        }
        Bytes input = readArchive(argv[2]);
        const std::size_t archiveSize = input.size();
        RestoreResult restored = restoreArchive(std::move(input));
        writeFile(argv[3], restored.bytes);
        std::cout << archiveSize << " bytes -> " << restored.bytes.size() << " bytes";
        std::cout << (restored.verified ? ", SHA-256 verified" : ", no stored digest") << std::endl;
        activityRecord.first = {restored.codec, archiveSize, restored.bytes.size(),
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - commandStart).count()), true};
        finishActivity(true);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        finishActivity(false);
        return 1;
    }
}
