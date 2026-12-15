#pragma once

#include "huffman.h"
#include <openssl/crypto.h>

// Decoders may produce partial plaintext before discovering malformed tokens.
struct DecodeFailureWiper {
    huffman::Bytes& bytes;
    bool complete = false;

    ~DecodeFailureWiper() {
        if (!complete && !bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};
