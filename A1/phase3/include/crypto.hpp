#pragma once
#include "common.hpp"
#include "dh.hpp"

void print_fgp(std::array<uint8_t, DH_SHARED_KEY_BYTES> key);

using Key = std::array<uint8_t, DH_SHARED_KEY_BYTES>;
constexpr int NONCE_BYTES = 12;
constexpr int TAG_BYTES = 16;
constexpr int MAX_ENVELOPE_BYTES = 2048;
constexpr int PW_HASH_BYTES = 32;
using PWHash = std::array<uint8_t, PW_HASH_BYTES>;

PWHash hash_password(const std::string& password);

class SecureReader : public Reader {
    std::vector<uint8_t> plaintext;
    size_t cursor = 0;
    const Key key;

    bool fetch(std::span<uint8_t> buf) override;
    bool decrypt(std::span<uint8_t> buf, std::span<const uint8_t> nonce,
                 std::span<const uint8_t> tag);

   public:
    SecureReader(int fd, const Key& key);
    ~SecureReader();

    bool get_chunk();
};

class SecureWriter : public Writer {
    bool encrypt(std::span<uint8_t> buf, std::span<uint8_t> nonce,
                 std::span<uint8_t> tag);
    const Key key;

   public:
    SecureWriter(const Key& key);
    ~SecureWriter();
    bool send(int fd) override;
};
