#pragma once
#include <netinet/in.h>
#include <string>
#include <cstdint>
#include <unordered_map>
#include <openssl/bn.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <array>
#include "dh.hpp"
#include "crypto.hpp"

struct ClientConnection {
    int sockfd;
    std::string ip_addr;
    uint16_t port;
    std::string username;
    std::array<uint8_t, DH_SHARED_KEY_BYTES> shared_key;
    PWHash pw_hash;
};

class Server {
public:
    Server(uint16_t port, std::string cred_file);
    Server(std::string ip, uint16_t port, std::string cred_file);
    ~Server();

    void start();

private:
    int sockfd;
    sockaddr_in addr;
    BIGNUM *priv_key, *pub_key;
    BN_CTX *bn_ctx;
    X509 *server_cert;
    EVP_PKEY *signing_key;
    std::vector<uint8_t> server_cert_der;
    std::string cred_file;
    
    std::unordered_map<std::string, int> username_to_fd;
    std::unordered_map<int, ClientConnection> fd_to_client;
    std::unordered_map<std::string, PWHash> creds;

    // in all these, a false return means client disconnected
    bool handle_new_conn(int conn_sockfd, sockaddr_in client_addr);
    bool dh_send_pubkey(ClientConnection&);  // signed
    bool dh_handshake(ClientConnection&);
    bool handle_auth(ClientConnection&);
    bool handle_signup(const ClientConnection&);
    bool handle_login(const ClientConnection&);
    bool handle_request(ClientConnection&);
    bool handle_who_request(ClientConnection&, SecureReader& r);
    bool handle_msg_request(ClientConnection&, SecureReader& r);
};
