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

    if (!aes_gcm_decrypt(encrypted, key, plaintext)) {
        std::cerr << "AES-GCM Decryption failed" << std::endl;
        return false;
    }

    return true;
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

bool SecureWriter::send(int fd) {
    if (buf.size() + NONCE_BYTES + TAG_BYTES > MAX_ENVELOPE_BYTES)
        return false;

    std::vector<uint8_t> envelope;
    if (!aes_gcm_encrypt(buf, key, envelope)) return false;

    uint32_t len = htobe32(envelope.size());
    if (!write_exact(fd,
                     std::span(reinterpret_cast<uint8_t*>(&len), sizeof(len))))
        return false;
    if (!write_exact(fd, std::span(envelope))) return false;
    buf.clear();
    return true;
}

bool aes_gcm_encrypt(const std::vector<uint8_t>& plaintext, const Key& key,
                     std::vector<uint8_t>& out) {
    std::vector<uint8_t> nonce(NONCE_BYTES);
    if (!RAND_bytes(nonce.data(), nonce.size())) return false;

    std::vector<uint8_t> ciphertext = plaintext;
    std::vector<uint8_t> tag(TAG_BYTES);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0;

    bool ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(),
                            nullptr) &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) &&
        EVP_EncryptUpdate(ctx, ciphertext.data(), &len, ciphertext.data(),
                          ciphertext.size()) &&
        EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) > 0 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tag.size(), tag.data());

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return false;

    out.clear();
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), tag.begin(), tag.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    return true;
}

bool aes_gcm_decrypt(const std::vector<uint8_t>& in, const Key& key,
                     std::vector<uint8_t>& plaintext) {
    if (in.size() < NONCE_BYTES + TAG_BYTES) return false;

    std::vector<uint8_t> nonce(in.begin(), in.begin() + NONCE_BYTES);
    std::vector<uint8_t> tag(in.begin() + NONCE_BYTES,
                             in.begin() + NONCE_BYTES + TAG_BYTES);
    std::vector<uint8_t> ciphertext(in.begin() + NONCE_BYTES + TAG_BYTES,
                                    in.end());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0;

    bool ok =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(),
                            nullptr) &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) &&
        EVP_DecryptUpdate(ctx, ciphertext.data(), &len, ciphertext.data(),
                          ciphertext.size()) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag.size(),
                            tag.data()) &&
        EVP_DecryptFinal_ex(ctx, ciphertext.data() + len, &len) > 0;

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return false;

    plaintext = std::move(ciphertext);
    return true;
}
