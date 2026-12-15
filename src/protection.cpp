#include "protection.h"

#include "integrity.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <climits>
#include <memory>
#include <stdexcept>

namespace protection {
namespace {
constexpr std::uint8_t formatVersion = 1;
constexpr std::uint8_t kdfId = 1;
constexpr std::size_t saltOffset = 6;
constexpr std::size_t nonceOffset = saltOffset + saltSize;
constexpr std::size_t lengthOffset = nonceOffset + nonceSize;
constexpr std::size_t keySize = 32;
constexpr std::size_t updateChunkSize = 1024 * 1024;

using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

struct KeyWiper {
    std::array<unsigned char, keySize>& key;
    ~KeyWiper() { OPENSSL_cleanse(key.data(), key.size()); }
};

struct BytesWiper {
    Bytes& bytes;
    bool active = true;
    ~BytesWiper() {
        if (active && !bytes.empty()) {
            OPENSSL_cleanse(bytes.data(), bytes.size());
        }
    }
};

std::uint64_t readLength(const std::uint8_t* bytes) {
    std::uint64_t value = 0;
    for (unsigned int i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(bytes[i]) << (i * 8);
    }
    return value;
}

void writeLength(std::uint8_t* bytes, std::uint64_t value) {
    for (unsigned int i = 0; i < 8; ++i) {
        bytes[i] = static_cast<std::uint8_t>(value >> (i * 8));
    }
}

void validatePassword(std::string_view password) {
    if (password.empty() || password.size() > maxPasswordSize) {
        throw std::runtime_error("Password must contain 1 to 1024 bytes");
    }
}

bool isCheckedCodec(const Bytes& data) {
    if (!integrity::hasMagic(data) || data.size() < integrity::headerSize + 4) {
        return false;
    }
    const std::size_t offset = static_cast<std::size_t>(integrity::headerSize);
    return (data[offset] == 'H' && data[offset + 1] == 'U' &&
            data[offset + 2] == 'F' && data[offset + 3] == '2') ||
           (data[offset] == 'L' && data[offset + 1] == 'Z' &&
            data[offset + 2] == '0' && data[offset + 3] == '1');
}

void deriveKey(std::string_view password, const std::uint8_t* salt,
               std::array<unsigned char, keySize>& key) {
    validatePassword(password);
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          salt, static_cast<int>(saltSize), pbkdf2Iterations,
                          EVP_sha256(), static_cast<int>(key.size()), key.data()) != 1) {
        throw std::runtime_error("Password key derivation failed");
    }
}

void initializeCipher(EVP_CIPHER_CTX* context, bool encrypting,
                      const std::array<unsigned char, keySize>& key,
                      const std::uint8_t* nonce) {
    const EVP_CIPHER* cipher = EVP_aes_256_gcm();
    const int initialized = encrypting
        ? EVP_EncryptInit_ex(context, cipher, nullptr, nullptr, nullptr)
        : EVP_DecryptInit_ex(context, cipher, nullptr, nullptr, nullptr);
    if (initialized != 1 ||
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(nonceSize), nullptr) != 1) {
        throw std::runtime_error("AES-GCM initialization failed");
    }
    const int keyed = encrypting
        ? EVP_EncryptInit_ex(context, nullptr, nullptr, key.data(), nonce)
        : EVP_DecryptInit_ex(context, nullptr, nullptr, key.data(), nonce);
    if (keyed != 1) {
        throw std::runtime_error("AES-GCM key setup failed");
    }
}

void authenticateHeader(EVP_CIPHER_CTX* context, bool encrypting,
                        const std::uint8_t* header) {
    int ignored = 0;
    const int result = encrypting
        ? EVP_EncryptUpdate(context, nullptr, &ignored, header,
                            static_cast<int>(headerSize))
        : EVP_DecryptUpdate(context, nullptr, &ignored, header,
                            static_cast<int>(headerSize));
    if (result != 1) {
        throw std::runtime_error("AES-GCM header authentication failed");
    }
}

void processCiphertext(EVP_CIPHER_CTX* context, bool encrypting,
                       const std::uint8_t* input, std::size_t inputSize,
                       std::uint8_t* output, std::size_t& outputSize) {
    for (std::size_t offset = 0; offset < inputSize;) {
        const std::size_t chunkSize = std::min(updateChunkSize, inputSize - offset);
        int produced = 0;
        const int result = encrypting
            ? EVP_EncryptUpdate(context, output + outputSize, &produced,
                                input + offset, static_cast<int>(chunkSize))
            : EVP_DecryptUpdate(context, output + outputSize, &produced,
                                input + offset, static_cast<int>(chunkSize));
        if (result != 1 || produced < 0 || static_cast<std::size_t>(produced) != chunkSize) {
            throw std::runtime_error("AES-GCM data processing failed");
        }
        outputSize += static_cast<std::size_t>(produced);
        offset += chunkSize;
    }
}
}

bool hasMagic(const Bytes& data) {
    return data.size() >= 4 && data[0] == 'G' && data[1] == 'C' &&
           data[2] == 'M' && data[3] == '1';
}

bool validateHeader(const std::uint8_t* header, std::size_t headerLength,
                    std::uint64_t archiveLength) {
    if (!header || headerLength < headerSize || archiveLength < headerSize + tagSize ||
        header[0] != 'G' || header[1] != 'C' || header[2] != 'M' || header[3] != '1' ||
        header[4] != formatVersion || header[5] != kdfId) {
        return false;
    }
    const std::uint64_t ciphertextLength = readLength(header + lengthOffset);
    const std::uint64_t available = archiveLength - headerSize - tagSize;
    return ciphertextLength >= integrity::headerSize + 4 &&
           ciphertextLength <= maxPayloadSize && ciphertextLength == available;
}

Bytes encrypt(Bytes checkedArchive, std::string_view password) {
    BytesWiper plaintextWiper{checkedArchive};
    validatePassword(password);
    if (!isCheckedCodec(checkedArchive) || checkedArchive.size() > maxPayloadSize) {
        throw std::runtime_error("Protected archives require one bounded CHK1 codec archive");
    }
    if (checkedArchive.size() > Bytes{}.max_size() - headerSize - tagSize - EVP_MAX_BLOCK_LENGTH) {
        throw std::runtime_error("Protected archive too large");
    }

    std::array<std::uint8_t, headerSize> header{};
    header[0] = 'G';
    header[1] = 'C';
    header[2] = 'M';
    header[3] = '1';
    header[4] = formatVersion;
    header[5] = kdfId;
    if (RAND_bytes(header.data() + saltOffset, static_cast<int>(saltSize)) != 1 ||
        RAND_bytes(header.data() + nonceOffset, static_cast<int>(nonceSize)) != 1) {
        throw std::runtime_error("Could not generate protected archive salt and nonce");
    }
    writeLength(header.data() + lengthOffset, checkedArchive.size());

    std::array<unsigned char, keySize> key{};
    KeyWiper keyWiper{key};
    deriveKey(password, header.data() + saltOffset, key);

    Bytes archive(headerSize + checkedArchive.size() + tagSize + EVP_MAX_BLOCK_LENGTH);
    std::copy(header.begin(), header.end(), archive.begin());
    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context) {
        throw std::runtime_error("Could not allocate AES-GCM context");
    }
    initializeCipher(context.get(), true, key, header.data() + nonceOffset);
    authenticateHeader(context.get(), true, header.data());
    std::size_t ciphertextSize = 0;
    processCiphertext(context.get(), true, checkedArchive.data(), checkedArchive.size(),
                      archive.data() + headerSize, ciphertextSize);
    int finalSize = 0;
    if (EVP_EncryptFinal_ex(context.get(), archive.data() + headerSize + ciphertextSize,
                            &finalSize) != 1 || finalSize != 0 ||
        ciphertextSize != checkedArchive.size() ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(tagSize),
                            archive.data() + headerSize + ciphertextSize) != 1) {
        throw std::runtime_error("AES-GCM encryption failed");
    }
    archive.resize(headerSize + ciphertextSize + tagSize);
    return archive;
}

Bytes decrypt(const Bytes& archive, std::string_view password) {
    validatePassword(password);
    if (archive.size() > maxArchiveSize ||
        !validateHeader(archive.data(), archive.size(), archive.size())) {
        throw std::runtime_error("Invalid GCM1 archive header or length");
    }
    const std::size_t ciphertextSize = static_cast<std::size_t>(
        readLength(archive.data() + lengthOffset));
    if (ciphertextSize > Bytes{}.max_size() - EVP_MAX_BLOCK_LENGTH) {
        throw std::runtime_error("Protected archive too large");
    }

    std::array<unsigned char, keySize> key{};
    KeyWiper keyWiper{key};
    deriveKey(password, archive.data() + saltOffset, key);
    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context) {
        throw std::runtime_error("Could not allocate AES-GCM context");
    }
    initializeCipher(context.get(), false, key, archive.data() + nonceOffset);
    authenticateHeader(context.get(), false, archive.data());

    Bytes plaintext(ciphertextSize + EVP_MAX_BLOCK_LENGTH);
    BytesWiper plaintextWiper{plaintext};
    std::size_t producedSize = 0;
    processCiphertext(context.get(), false, archive.data() + headerSize, ciphertextSize,
                      plaintext.data(), producedSize);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(tagSize),
                            const_cast<std::uint8_t*>(archive.data() + headerSize + ciphertextSize)) != 1) {
        throw std::runtime_error("Invalid GCM1 authentication tag");
    }
    int finalSize = 0;
    if (EVP_DecryptFinal_ex(context.get(), plaintext.data() + producedSize, &finalSize) != 1 ||
        finalSize < 0 || producedSize + static_cast<std::size_t>(finalSize) != ciphertextSize) {
        throw std::runtime_error("Password incorrect or protected archive damaged");
    }
    plaintext.resize(ciphertextSize);
    if (!isCheckedCodec(plaintext)) {
        throw std::runtime_error("Authenticated payload is not one CHK1 codec archive");
    }
    plaintextWiper.active = false;
    return plaintext;
}
}
