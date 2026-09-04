#include "common.hpp"
#include "crypto.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <iostream>
#include <iomanip>

void print_fgp(std::array<uint8_t, DH_SHARED_KEY_BYTES> key) {
    // print fingerprint
    std::array<uint8_t, DH_SHARED_KEY_BYTES> fgp;
    if (!dh_get_shared_key_fgp(key, fgp)) {
        std::cerr << "Couldn't get fgp" << std::endl;
    } else {
        std::cout << "shared key fingerprint: " << std::endl;
        for (uint8_t b : fgp)
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<int>(b);
        std::cout << std::dec << std::endl;
    }
}

PWHash hash_password(const std::string& password) {
    PWHash ret;
    EVP_Digest(password.data(), password.size(), ret.data(), nullptr,
               EVP_sha256(), nullptr);
    return ret;
}

SecureReader::SecureReader(int fd, const Key& key) : Reader(fd), key(key) {}
SecureReader::~SecureReader() {}

bool SecureReader::get_chunk() {
    uint32_t len;
    if (!read_exact(fd,
                    std::span(reinterpret_cast<uint8_t*>(&len), sizeof(len))))
        return false;
    len = be32toh(len);
    if (len < NONCE_BYTES + TAG_BYTES || len > MAX_ENVELOPE_BYTES)
        return false;

    std::vector<uint8_t> encrypted;
    encrypted.resize(len);

    if (!read_exact(fd, std::span(encrypted.data(), encrypted.size())))
        return false;

    std::vector<uint8_t> nonce(encrypted.begin(),
                               encrypted.begin() + NONCE_BYTES);
    std::vector<uint8_t> tag(encrypted.begin() + NONCE_BYTES,
                             encrypted.begin() + NONCE_BYTES + TAG_BYTES);
    encrypted.erase(encrypted.begin(),
                    encrypted.begin() + NONCE_BYTES + TAG_BYTES);

    if (!decrypt(encrypted, nonce, tag)) {
        std::cerr << "AES-GCM Decryption failed" << std::endl;
        return false;
    }
    auto b = std::span(encrypted);
    plaintext.assign(b.begin(), b.end());

    return true;
}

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

bool SecureReader::fetch(std::span<uint8_t> buf) {
    if (cursor + buf.size() > plaintext.size()) return false;
    std::copy(plaintext.begin() + cursor,
              plaintext.begin() + cursor + buf.size(), buf.data());
    cursor += buf.size();
    return true;
}

SecureWriter::SecureWriter(const Key& key) : key(key) {}
SecureWriter::~SecureWriter() {}

bool SecureWriter::encrypt(std::span<uint8_t> buf, std::span<uint8_t> nonce,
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
    if (buf.size() + NONCE_BYTES + TAG_BYTES > MAX_ENVELOPE_BYTES)
        return false;

    std::vector<uint8_t> nonce(NONCE_BYTES);
    if (!RAND_bytes(nonce.data(), nonce.size())) return false;

    std::vector<uint8_t> tag(TAG_BYTES);
    if (!encrypt(buf, nonce, tag)) return false;
    
    std::vector<uint8_t> envelope;
    envelope.insert(envelope.end(), nonce.begin(), nonce.end());
    envelope.insert(envelope.end(), tag.begin(), tag.end());
    envelope.insert(envelope.end(), buf.begin(), buf.end());

    uint32_t len = htobe32(envelope.size());
    if (!write_exact(fd,
                     std::span(reinterpret_cast<uint8_t*>(&len), sizeof(len))))
        return false;
    if (!write_exact(fd, std::span(envelope))) return false;
    buf.clear();
    return true;
}
