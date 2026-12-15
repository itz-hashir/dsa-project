#include "protection.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <poll.h>
#include <pty.h>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

class TemporaryDirectory {
public:
    TemporaryDirectory() {
        char pattern[] = "/tmp/dsa-password-cli-XXXXXX";
        const char* created = mkdtemp(pattern);
        require(created != nullptr, "Could not create test directory");
        path_ = created;
    }

    ~TemporaryDirectory() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    std::string file(const std::string& name) const { return path_ + "/" + name; }

private:
    std::string path_;
};

void writeFile(const std::string& path, const std::string& contents) {
    std::ofstream file(path, std::ios::binary);
    require(bool(file.write(contents.data(), static_cast<std::streamsize>(contents.size()))),
            "Could not write test fixture");
}

std::string readFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    require(bool(file), "Expected output file is missing");
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

class Command {
public:
    explicit Command(const std::vector<std::string>& arguments, bool limitMemory = false) {
        termios initial{};
        initial.c_iflag = ICRNL;
        initial.c_oflag = OPOST | ONLCR;
        initial.c_cflag = CREAD | CS8;
        initial.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK;
        initial.c_cc[VINTR] = 3;
        initial.c_cc[VQUIT] = 28;
        initial.c_cc[VERASE] = 127;
        initial.c_cc[VKILL] = 21;
        initial.c_cc[VEOF] = 4;
        initial.c_cc[VMIN] = 1;
        initial.c_cc[VTIME] = 0;
        initial.c_cc[VSUSP] = 26;
        cfsetispeed(&initial, B38400);
        cfsetospeed(&initial, B38400);
        pid_ = forkpty(&master_, nullptr, &initial, nullptr);
        require(pid_ >= 0, "Could not start CLI under a pseudo-terminal");
        if (pid_ == 0) {
            if (limitMemory) {
                const rlimit limit{128ULL * 1024 * 1024, 128ULL * 1024 * 1024};
                if (setrlimit(RLIMIT_AS, &limit) != 0) _exit(126);
            }
            std::vector<char*> argv;
            argv.push_back(const_cast<char*>("./build/dsa"));
            for (const auto& argument : arguments) {
                argv.push_back(const_cast<char*>(argument.c_str()));
            }
            argv.push_back(nullptr);
            execv(argv[0], argv.data());
            _exit(127);
        }
        const int flags = fcntl(master_, F_GETFL);
        if (flags < 0 || fcntl(master_, F_SETFL, flags | O_NONBLOCK) != 0) {
            kill(pid_, SIGKILL);
            while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
            close(master_);
            throw std::runtime_error("Could not configure pseudo-terminal");
        }
    }

    Command(const Command&) = delete;
    Command& operator=(const Command&) = delete;

    ~Command() {
        if (!reaped_) {
            kill(pid_, SIGKILL);
            while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
        }
        if (master_ >= 0) close(master_);
    }

    void waitFor(const std::string& prompt) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        for (;;) {
            const auto found = transcript_.find(prompt, consumed_);
            if (found != std::string::npos) {
                consumed_ = found + prompt.size();
                require(!echoEnabled(), "Password prompt did not disable terminal echo");
                return;
            }
            require(!reap(), "CLI exited before the expected password prompt");
            require(std::chrono::steady_clock::now() < deadline, "Password prompt timed out");
            pump(50);
        }
    }

    void send(const std::string& input) {
        std::size_t offset = 0;
        while (offset < input.size()) {
            const ssize_t written = write(master_, input.data() + offset, input.size() - offset);
            if (written < 0 && errno == EINTR) continue;
            require(written > 0, "Could not answer password prompt");
            offset += static_cast<std::size_t>(written);
        }
    }

    void answer(const std::string& prompt, const std::string& password) {
        waitFor(prompt);
        secrets_.push_back(password);
        send(password + "\n");
    }

    void interrupt(int signalNumber) {
        if (signalNumber == SIGINT) {
            send(std::string(1, 3));
        } else {
            require(kill(pid_, signalNumber) == 0, "Could not interrupt password prompt");
        }
    }

    int finish() {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!reap()) {
            require(std::chrono::steady_clock::now() < deadline, "CLI did not finish before timeout");
            pump(50);
        }
        pump(0);
        for (const auto& secret : secrets_) {
            require(transcript_.find(secret) == std::string::npos, "Password was echoed to the terminal");
        }
        require(echoEnabled(), "CLI left terminal echo disabled");
        return status_;
    }

    void expectExit(int code, const std::string& message = {}) {
        const int status = finish();
        require(WIFEXITED(status) && WEXITSTATUS(status) == code, "CLI returned an unexpected status");
        require(message.empty() || transcript_.find(message) != std::string::npos,
                "CLI did not report the expected result");
    }

    const std::string& transcript() const { return transcript_; }

private:
    pid_t pid_ = -1;
    int master_ = -1;
    bool reaped_ = false;
    int status_ = 0;
    std::size_t consumed_ = 0;
    std::string transcript_;
    std::vector<std::string> secrets_;

    bool echoEnabled() const {
        termios settings{};
        require(tcgetattr(master_, &settings) == 0, "Could not inspect terminal settings");
        return (settings.c_lflag & ECHO) != 0;
    }

    bool reap() {
        if (reaped_) return true;
        const pid_t result = waitpid(pid_, &status_, WNOHANG);
        require(result >= 0 || errno == EINTR, "Could not wait for CLI process");
        reaped_ = result == pid_;
        return reaped_;
    }

    void pump(int milliseconds) {
        pollfd descriptor{master_, POLLIN, 0};
        int ready;
        do {
            ready = poll(&descriptor, 1, milliseconds);
        } while (ready < 0 && errno == EINTR);
        require(ready >= 0, "Could not wait for terminal output");
        if (ready == 0) return;
        for (;;) {
            char buffer[1024];
            const ssize_t count = read(master_, buffer, sizeof(buffer));
            if (count > 0) {
                transcript_.append(buffer, static_cast<std::size_t>(count));
                require(transcript_.size() <= 64 * 1024, "CLI exceeded the output limit");
            } else if (count < 0 && errno == EINTR) {
                continue;
            } else if (count == 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == EIO) {
                return;
            } else {
                throw std::runtime_error("Could not read terminal output");
            }
        }
    }
};

const std::string password = "test-secret-do-not-echo-7842";
const std::string badPassword = "wrong-test-secret-8925";
const std::string keptContents = "existing destination must survive";

std::vector<std::string> compressionArguments(bool lz77, const std::string& input,
                                              const std::string& output) {
    std::vector<std::string> arguments{"compress", "--password"};
    if (lz77) arguments.push_back("--lz77");
    arguments.push_back(input);
    arguments.push_back(output);
    return arguments;
}

void checkCodec(const TemporaryDirectory& directory, bool lz77, const std::string& original) {
    const std::string prefix = lz77 ? "lz77-" : "huffman-";
    const auto input = directory.file("input");
    const auto archive = directory.file(prefix + "protected");
    const auto output = directory.file(prefix + "restored");
    {
        Command command(compressionArguments(lz77, input, archive));
        command.answer("New password: ", password);
        command.answer("Confirm password: ", password);
        command.expectExit(0, " bytes -> ");
    }
    const auto protectedBytes = readFile(archive);
    require(protectedBytes.compare(0, 4, "GCM1") == 0, "Protected CLI output has no GCM1 header");
    {
        Command command({"verify", archive});
        command.answer("Password: ", password);
        command.expectExit(0, "SHA-256 integrity check passed");
    }
    {
        Command command({"decompress", archive, output});
        command.answer("Password: ", password);
        command.expectExit(0, "SHA-256 verified");
        require(readFile(output) == original, "Protected CLI round trip changed the input");
    }
    {
        Command command({"verify", archive});
        command.answer("Password: ", badPassword);
        command.expectExit(1, "Password incorrect or protected archive damaged");
    }

    auto changedTag = protectedBytes;
    changedTag.back() = static_cast<char>(static_cast<unsigned char>(changedTag.back()) ^ 1U);
    const auto damaged = directory.file(prefix + "damaged");
    writeFile(damaged, changedTag);
    for (bool tampered : {false, true}) {
        const auto selected = tampered ? damaged : archive;
        const auto selectedPassword = tampered ? password : badPassword;
        const auto absent = directory.file(prefix + (tampered ? "tag-absent" : "password-absent"));
        const auto preserved = directory.file(prefix + (tampered ? "tag-preserved" : "password-preserved"));
        writeFile(preserved, keptContents);
        for (const auto& destination : {absent, preserved}) {
            Command command({"decompress", selected, destination});
            command.answer("Password: ", selectedPassword);
            command.expectExit(1, "Password incorrect or protected archive damaged");
        }
        require(!std::filesystem::exists(absent), "Authentication failure created an output file");
        require(readFile(preserved) == keptContents, "Authentication failure replaced an existing output");
    }
    {
        const auto mismatch = directory.file(prefix + "mismatch");
        Command command(compressionArguments(lz77, input, mismatch));
        command.answer("New password: ", password);
        command.answer("Confirm password: ", badPassword);
        command.expectExit(1, "Passwords do not match");
        require(!std::filesystem::exists(mismatch), "Password mismatch created output");
    }
}

void checkInterruptedPrompt(const TemporaryDirectory& directory, int signalNumber) {
    const auto output = directory.file("interrupted-" + std::to_string(signalNumber));
    Command command(compressionArguments(false, directory.file("input"), output));
    command.waitFor("New password: ");
    command.interrupt(signalNumber);
    const int status = command.finish();
    require(WIFSIGNALED(status) && WTERMSIG(status) == signalNumber,
            "Password prompt did not preserve interruption semantics");
    require(!std::filesystem::exists(output), "Interrupted password prompt created output");
}

void checkOversizeInput(const TemporaryDirectory& directory) {
    const auto input = directory.file("oversize");
    const int fd = open(input.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    require(fd >= 0, "Could not create sparse input");
    const int result = ftruncate(fd, static_cast<off_t>(protection::maxPayloadSize + 1));
    close(fd);
    require(result == 0, "Could not resize sparse input");
    for (bool lz77 : {false, true}) {
        const auto output = directory.file(lz77 ? "oversize-lz77" : "oversize-huffman");
        Command command(compressionArguments(lz77, input, output), true);
        command.expectExit(1, "Input too large");
        require(command.transcript().find("password:") == std::string::npos,
                "Oversize input reached the password prompt");
        require(!std::filesystem::exists(output), "Oversize input created output");
    }
}
}

int main() {
    try {
        TemporaryDirectory directory;
        std::string original;
        for (int repetition = 0; repetition < 4; ++repetition) {
            for (int byte = 0; byte < 256; ++byte) original.push_back(static_cast<char>(byte));
            original += "ABABABA";
        }
        writeFile(directory.file("input"), original);
        checkCodec(directory, false, original);
        checkCodec(directory, true, original);
        checkInterruptedPrompt(directory, SIGINT);
        checkInterruptedPrompt(directory, SIGTERM);
        checkOversizeInput(directory);
        std::cout << "Password CLI tests passed" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
