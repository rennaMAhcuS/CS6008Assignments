#pragma once
#include <netinet/in.h>
#include <cstdint>
#include <string>
#include <openssl/bn.h>
#include <array>
#include "dh.hpp"
#include "crypto.hpp"

enum class ConnStatus : uint8_t {
    CONNECTED = 0,
    DISCONNECTED = 1,
};

class Client {
   public:
    Client(std::string server_ip, uint16_t server_port, std::string username,
           std::string password, bool is_signup);
    ~Client();

    void run();

   private:
    int sockfd;
    sockaddr_in serv_addr;
    std::string username;
    std::string chat_partner;
    bool manual_quit = false;
    ConnStatus status = ConnStatus::DISCONNECTED;

    BIGNUM *priv_key, *pub_key;
    std::array<uint8_t, DH_SHARED_KEY_BYTES> shared_key;
    BN_CTX* bn_ctx;

    // in all these a false return means server got disconnected
    bool handle_stdin();
    bool handle_response();
    bool handle_who_response(SecureReader& r);
    bool handle_msg_response(SecureReader& r);

    bool dh_handshake();
    bool get_server_cert(X509*&);
    bool get_and_verify_server_pubkey(BIGNUM*& s_pubkey);

    bool send_msg(const std::string& msg);
    bool send_who();
    void quit();
};
