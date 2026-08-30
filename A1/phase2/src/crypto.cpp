#include "common.hpp"
#include "crypto.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>

SecureReader::SecureReader(int fd, const Key& key) : Reader(fd), key(key) {
    uint32_t len;
    if (!read_exact(fd, as_writable_bytes(std::span(&len, 1)))) {
        ok = false;
        return;
    }
    len = be32toh(len);

    std::vector<uint8_t> encrypted;
    encrypted.resize(len);

    if (!read_exact(fd, as_writable_bytes(
                            std::span(encrypted.data(), encrypted.size())))) {
        ok = false;
        return;
    }

    std::vector<uint8_t> nonce(encrypted.begin(),
                               encrypted.begin() + NONCE_BYTES);
    std::vector<uint8_t> tag(encrypted.begin() + NONCE_BYTES,
                             encrypted.begin() + NONCE_BYTES + TAG_BYTES);
    encrypted.erase(encrypted.begin(),
                    encrypted.begin() + NONCE_BYTES + TAG_BYTES);

    if (!decrypt(encrypted, nonce, tag)) {
        ok = false;
        return;
    }
    auto b = std::as_bytes(std::span(encrypted));
    plaintext.assign(b.begin(), b.end());
}

SecureReader::~SecureReader() {}


bool SecureReader::decrypt(std::span<uint8_t> data,
                           std::span<const uint8_t> nonce,
                           std::span<const uint8_t> tag) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0;

    bool ok =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(),
                            nullptr) &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) &&
        EVP_DecryptUpdate(ctx, data.data(), &len, data.data(), data.size()) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag.size(),
                            const_cast<uint8_t*>(tag.data())) &&
        EVP_DecryptFinal_ex(ctx, data.data() + len, &len) > 0;

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool SecureReader::fetch(std::span<std::byte> buf) {
    if (cursor + buf.size() > plaintext.size()) return false;
    std::copy(plaintext.begin() + cursor,
              plaintext.begin() + cursor + buf.size(), buf.data());
    cursor += buf.size();
    return true;
}

SecureWriter::SecureWriter(const Key& key) : key(key) {}
SecureWriter::~SecureWriter() {}

bool SecureWriter::encrypt(std::span<std::byte> buf, std::span<uint8_t> nonce,
                           std::span<uint8_t> tag) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0;

    bool ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(),
                            nullptr) &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) &&
        EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(buf.data()),
                          &len, reinterpret_cast<unsigned char*>(buf.data()),
                          buf.size()) &&
        EVP_EncryptFinal_ex(ctx,
                            reinterpret_cast<unsigned char*>(buf.data()) + len,
                            &len) > 0 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tag.size(), tag.data());

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool SecureWriter::send(int fd) {
    std::vector<uint8_t> nonce(NONCE_BYTES);
    if (!RAND_bytes(nonce.data(), nonce.size())) return false;

    std::vector<uint8_t> tag(TAG_BYTES);
    if (!encrypt(buf, nonce, tag)) return false;
    
    std::vector<uint8_t> envelope;
    envelope.insert(envelope.end(), nonce.begin(), nonce.end());
    envelope.insert(envelope.end(), tag.begin(), tag.end());
    auto ct = std::as_bytes(std::span(buf));
    envelope.insert(envelope.end(), (uint8_t*)ct.data(),
                    (uint8_t*)ct.data() + ct.size());

    uint32_t len = htobe32(envelope.size());
    if (!write_exact(fd, as_bytes(std::span(&len, 1)))) return false;
    if (!write_exact(fd, as_bytes(std::span(envelope)))) return false;
    buf.clear();
    return true;
}
