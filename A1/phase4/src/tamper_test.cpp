#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <iostream>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "common.hpp"
#include "crypto.hpp"
#include "dh.hpp"

static void append_string(std::vector<uint8_t>& buf, const std::string& s) {
    uint32_t len = htobe32(s.size());
    auto* p = reinterpret_cast<uint8_t*>(&len);
    buf.insert(buf.end(), p, p + sizeof(len));
    buf.insert(buf.end(), s.begin(), s.end());
}

int main(int argc, char* argv[]) {
    if (argc != 5) {
        std::cerr << "Usage: " << argv[0]
                  << " <server-ip> <server-port> <username> <password>"
                  << std::endl;
        return 1;
    }
    std::string ip = argv[1];
    uint16_t port = std::atoi(argv[2]);
    std::string username = argv[3];
    std::string password = argv[4];

    int sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    must(sockfd != -1, "socket");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    must(inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) == 1, "ip");
    must(connect(sockfd, (sockaddr*)&addr, sizeof(addr)) == 0, "connect");

    BN_CTX* bn_ctx = BN_CTX_new();
    BIGNUM* priv_key = dh_gen_priv_key();
    BIGNUM* pub_key = dh_get_public(priv_key, bn_ctx);

    Writer w;
    std::vector<uint8_t> pub_str(BN_num_bytes(pub_key));
    BN_bn2bin(pub_key, pub_str.data());
    w.put_bytes(pub_str);
    must(w.send(sockfd), "send pubkey");

    Reader r(sockfd);
    std::vector<uint8_t> s_pub_str;
    must(r.get_bytes(s_pub_str, DH_MAX_PUB_KEY_BYTES), "get server pubkey");
    BIGNUM* s_pub_key = BN_new();
    must(BN_bin2bn(s_pub_str.data(), s_pub_str.size(), s_pub_key) != nullptr,
         "parse server pubkey");

    Key shared_key;
    must(dh_get_shared_key(s_pub_key, priv_key, shared_key, bn_ctx),
         "derive shared key");
    std::cout << "DH handshake done" << std::endl;

    {
        SecureWriter aw(shared_key);
        aw.put_u8(static_cast<uint8_t>(AuthRequestType::LOGIN));
        aw.put_string(username);
        aw.put_string(password);
        must(aw.send(sockfd), "send login");

        SecureReader ar(sockfd, shared_key);
        must(ar.get_chunk(), "get login response");
        uint8_t ack;
        must(ar.get_u8(ack), "get login ack");
        must(static_cast<AuthResponseType>(ack) == AuthResponseType::SUCCESS,
             "login failed");
        std::cout << "Login succeeded" << std::endl;
    }

    std::vector<uint8_t> plaintext;
    plaintext.push_back(static_cast<uint8_t>(RequestType::MSG));
    append_string(plaintext, username);  // send to self, keeps demo simple
    append_string(plaintext, "hello, this was a legitimate message");

    std::vector<uint8_t> nonce(NONCE_BYTES);
    must(RAND_bytes(nonce.data(), nonce.size()), "gen nonce");

    std::vector<uint8_t> tag(TAG_BYTES);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    must(ctx != nullptr, "evp ctx");
    int len = 0;
    bool ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(),
                            nullptr) &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, shared_key.data(),
                           nonce.data()) &&
        EVP_EncryptUpdate(ctx, plaintext.data(), &len, plaintext.data(),
                          plaintext.size()) &&
        EVP_EncryptFinal_ex(ctx, plaintext.data() + len, &len) > 0 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tag.size(), tag.data());
    must(ok, "encrypt");
    EVP_CIPHER_CTX_free(ctx);

    plaintext[0] ^= 0xFF;
    std::cout << "Flipped one ciphertext byte before sending" << std::endl;

    std::vector<uint8_t> envelope;
    envelope.insert(envelope.end(), nonce.begin(), nonce.end());
    envelope.insert(envelope.end(), tag.begin(), tag.end());
    envelope.insert(envelope.end(), plaintext.begin(), plaintext.end());

    uint32_t env_len = htobe32(envelope.size());
    must(write_exact(sockfd, std::span(reinterpret_cast<uint8_t*>(&env_len),
                                       sizeof(env_len))),
         "send envelope length");
    must(write_exact(sockfd, std::span(envelope)), "send envelope");

    std::cout << "Sent this tampered text" << std::endl;

    close(sockfd);
    BN_free(pub_key);
    BN_free(s_pub_key);
    BN_CTX_free(bn_ctx);
}
