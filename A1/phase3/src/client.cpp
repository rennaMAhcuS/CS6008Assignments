#include <openssl/x509.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <iostream>
#include <poll.h>
#include <openssl/evp.h>
#include <iomanip>
#include "common.hpp"
#include "crypto.hpp"
#include "client.hpp"
#include "dh.hpp"
#include "pki.hpp"

Client::Client(std::string serv_ip_addr, uint16_t serv_port,
               std::string username, std::string password, bool is_signup)
    : username(username) {
    sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    must(sockfd != -1, "Creating socket");

    serv_addr = {};
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(serv_port);
    must(inet_pton(AF_INET, serv_ip_addr.c_str(), &serv_addr.sin_addr) == 1,
         "IP Address given");

    must(connect(sockfd, (sockaddr*)&serv_addr, sizeof(serv_addr)) == 0,
         "Connecting to server");

    bn_ctx = BN_CTX_new();
    priv_key = dh_gen_priv_key();
    pub_key = dh_get_public(priv_key, bn_ctx);

    if (!dh_handshake()) {
        std::cout << "DH Handshake Failed" << std::endl;
        std::exit(1);
    }

    AuthRequestType auth_req =
        is_signup ? AuthRequestType::SIGNUP : AuthRequestType::LOGIN;

    SecureWriter w(shared_key);
    w.put_u8(static_cast<uint8_t>(auth_req));
    w.put_string(username);
    w.put_string(password);
    if (!w.send(sockfd)) {
        std::cerr << "Couldn't send username+password" << std::endl;
        std::exit(1);
    }

    SecureReader r(sockfd, shared_key);
    if (!r.get_chunk()) {
        std::cerr << "Couldn't establish secure connection" << std::endl;
        std::exit(1);
    }

    uint8_t raw_ack;
    if (!r.get_u8(raw_ack)) {
        std::cerr << "Couldn't get connection ACK from server" << std::endl;
        std::exit(1);
    }

    AuthResponseType ack = static_cast<AuthResponseType>(raw_ack);

    switch (ack) {
        case AuthResponseType::SUCCESS: {
            status = ConnStatus::CONNECTED;
            std::cout << "Authentication Success" << std::endl;
        } break;
        case AuthResponseType::FAILURE: {
            status = ConnStatus::DISCONNECTED;
            std::cout << "Authentication failed" << std::endl;
        } break;
        default:
            status = ConnStatus::DISCONNECTED;
            std::cout << "Unknown server ack: " << static_cast<int>(ack)
                      << std::endl;
    }
}

Client::~Client() {
    BN_CTX_free(bn_ctx);
    close(sockfd);
}

void Client::run() {
    if (status != ConnStatus::CONNECTED) {
        std::cerr << "Not connected to the server" << std::endl;
        return;
    }

    pollfd fds[2] = {{STDIN_FILENO, POLLIN, 0}, {sockfd, POLLIN, 0}};

    while (status == ConnStatus::CONNECTED) {
        if (poll(fds, 2, -1) == -1) {
            std::perror("poll");
            break;
        }

        if (fds[0].revents & POLLIN)
            if (!handle_stdin()) status = ConnStatus::DISCONNECTED;
        if (fds[1].revents & POLLIN)
            if (!handle_response()) status = ConnStatus::DISCONNECTED;
    }
    if (!manual_quit) std::cerr << "Server Disconnected" << std::endl;
}

bool Client::get_server_cert(X509* &cert) {
    Reader r(sockfd);
    std::vector<uint8_t> cert_bytes;
    if (!r.get_bytes(cert_bytes, MAX_CERT_BYTES)) return false;

    X509 *ca_cert = load_cert("pki/ca.crt");
    cert = parse_and_verify_cert(cert_bytes, ca_cert, SERVER_CN);
    X509_free(ca_cert);
    return (cert != nullptr);
}

bool Client::get_and_verify_server_pubkey(BIGNUM*& s_pubkey) {
    X509 *s_cert;
    if (!get_server_cert(s_cert)) {
        std::cerr << "Couldn't verify server's certificate" << std::endl;
        return false;
    }

    // get server pubkey with sig
    Reader r(sockfd);
    std::vector<uint8_t> s_pub_str, sig;
    if (!r.get_bytes(s_pub_str, DH_MAX_PUB_KEY_BYTES)) return false;
    if (!r.get_bytes(sig, MAX_SIG_BYTES)) return false;

    // verify sig
    EVP_PKEY* s_signing_pubkey = X509_get_pubkey(s_cert);
    bool ok = verify_signature(s_pub_str, sig, s_signing_pubkey);
    EVP_PKEY_free(s_signing_pubkey);
    X509_free(s_cert);
    if (!ok) {
        std::cerr << "Couldn't verify server's DH pubkey" << std::endl;
        return false;
    }

    return BN_bin2bn(s_pub_str.data(), s_pub_str.size(), s_pubkey);
}

bool Client::dh_handshake() {
    BIGNUM* s_pubkey = BN_new();
    if (!get_and_verify_server_pubkey(s_pubkey)) {
        BN_free(s_pubkey);
        return false;
    }

    // send client pubkey
    Writer w;
    std::vector<uint8_t> pub_str;
    pub_str.resize(BN_num_bytes(pub_key));
    BN_bn2bin(pub_key, pub_str.data());
    w.put_bytes(pub_str);
    if (!w.send(sockfd)) {
        BN_free(s_pubkey);
        return false;
    }

    bool ok = dh_get_shared_key(s_pubkey, priv_key, shared_key, bn_ctx);
    BN_free(s_pubkey);
    if (!ok) return false;

    print_fgp(shared_key);
    return true;
}

bool Client::handle_stdin() {
    std::string line;

    do {
        if (!std::getline(std::cin, line)) {
            quit();
            return true;
        }

        if (line.starts_with("@") and line.size() > 1) {
            size_t sp = line.find(' ');
            std::string partner =
                line.size() > 1
                    ? line.substr(1, sp == std::string::npos ? std::string::npos
                                                             : sp - 1)
                    : "";
            std::string msg =
                sp == std::string::npos ? "" : line.substr(sp + 1);
            if (!partner.empty()) chat_partner = partner;
            if (!msg.empty())
                if (!send_msg(msg)) return false;
        } else if (line.starts_with("/chat ")) {
            chat_partner = line.substr(6);
        } else if (line == "/who") {
            if (!send_who()) return false;
        } else if (line == "/quit") {
            quit();
        } else if (!send_msg(line)) {
            return false;
        }
    } while (status == ConnStatus::CONNECTED && std::cin.rdbuf()->in_avail() > 0);
    return true;
}

bool Client::handle_response() {
    SecureReader r(sockfd, shared_key);
    if (!r.get_chunk()) return false;

    uint8_t packet_type;
    if (!r.get_u8(packet_type)) return false;
    switch (static_cast<ResponseType>(packet_type)) {
        case ResponseType::WHO: return handle_who_response(r);
        case ResponseType::MSG: return handle_msg_response(r);
    }
    std::cerr << "Unknown response type: " << static_cast<int>(packet_type)
              << std::endl;
    return true;
}

bool Client::handle_who_response(SecureReader& r) {
    uint32_t num_online;
    if (!r.get_u32(num_online)) return false;
    if (num_online > MAX_ONLINE) {
        std::cerr << "#online: " << num_online << std::endl;
        return true;
    }

    std::cout << "Online: " << std::endl;
    for (size_t i = 0; i < num_online; i++) {
        std::string username;
        if (!r.get_string(username, MAX_USERNAME_LEN)) return false;
        std::cout << username << std::endl;
    }

    return true;
}

bool Client::handle_msg_response(SecureReader& r) {
    std::string src_username, msg;
    if (!r.get_string(src_username, MAX_USERNAME_LEN)) return false;
    if (!r.get_string(msg, MAX_MSG_LEN)) return false;

    std::cout << "Message from " << src_username << ": " << std::endl;
    std::cout << "'" << msg << "'" << std::endl;
    return true;
}

bool Client::send_msg(const std::string& msg) {
    SecureWriter w(shared_key);
    w.put_u8(static_cast<uint8_t>(RequestType::MSG));
    w.put_string(chat_partner);
    w.put_string(msg);
    return w.send(sockfd);
}

bool Client::send_who() {
    SecureWriter w(shared_key);
    w.put_u8(static_cast<uint8_t>(RequestType::WHO));
    return w.send(sockfd);
}

void Client::quit() {
    manual_quit = true;
    status = ConnStatus::DISCONNECTED;
}

int main(int argc, char* argv[]) {
    std::vector<std::string> args;
    bool is_signup = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--signup") is_signup = true;
        else args.push_back(a);
    }

    if (args.size() != 4) {
        std::cerr
            << "Usage: " << argv[0]
            << " <server-ip> <server-port> <username> <password> [--signup]"
            << std::endl;
        std::exit(1);
    }

    Client client(args[0], std::atoi(args[1].c_str()), args[2], args[3],
                  is_signup);
    if (!is_signup) client.run();
}
