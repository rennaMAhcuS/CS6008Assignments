#pragma once
#include "common.hpp"
#include "dh.hpp"

using Key = std::array<uint8_t, DH_SHARED_KEY_BYTES>;
constexpr int NONCE_BYTES = 12;
constexpr int TAG_BYTES = 16;

class SecureReader : public Reader {
    std::vector<std::byte> plaintext;
    size_t cursor = 0;
    bool ok = true;
    const Key key;

    bool fetch(std::span<std::byte> buf) override;
    bool decrypt(std::span<uint8_t> buf, std::span<const uint8_t> nonce,
                 std::span<const uint8_t> tag);

   public:
    SecureReader(int fd, const Key& key);
    ~SecureReader();

    bool isok() { return ok; }
};

class SecureWriter : public Writer {
    bool encrypt(std::span<std::byte> buf, std::span<uint8_t> nonce,
                 std::span<uint8_t> tag);
    const Key key;

   public:
    SecureWriter(const Key& key);
    ~SecureWriter();
    bool send(int fd) override;
};
