#include <iostream>
#include <openssl/bn.h>
#include <poll.h>
#include <unistd.h>
#include <iomanip>
#include "common.hpp"
#include "crypto.hpp"
#include "dh.hpp"

struct ClientConnection {
    int sockfd;
    std::string ip_addr;
    uint16_t port;
    std::string username, password;
    std::array<uint8_t, DH_SHARED_KEY_BYTES> shared_key;
    PWHash pw_hash;
};

bool dh_handshake(int sockfd, BIGNUM* pub_key, BIGNUM* priv_key, BN_CTX* bn_ctx,
                  std::array<uint8_t, DH_SHARED_KEY_BYTES>& shared_key) {
    // send server's pub key
    Writer w;
    std::vector<uint8_t> pub_str(BN_num_bytes(pub_key), 0);
    BN_bn2bin(pub_key, pub_str.data());
    w.put_bytes(pub_str);
    if (!w.send(sockfd)) return false;

    // get the client's pub key
    Reader r(sockfd);
    std::vector<uint8_t> c_pub_str;
    if (!r.get_bytes(c_pub_str, DH_MAX_PUB_KEY_BYTES)) return false;
    BIGNUM* c_pub_key = BN_new();
    if (!BN_bin2bn(c_pub_str.data(), c_pub_str.size(), c_pub_key)) {
        BN_free(c_pub_key);
        return false;
    }

    if (!dh_get_shared_key(c_pub_key, priv_key, shared_key, bn_ctx)) {
        BN_free(c_pub_key);
        return false;
    }

    // print fingerprint
    std::array<uint8_t, DH_SHARED_KEY_BYTES> fgp;
    if (!dh_get_shared_key_fgp(shared_key, fgp)) {
        std::cerr << "Couldn't get fgp" << std::endl;
    } else {
        std::cout << "shared key fingerprint: " << std::endl;
        for (uint8_t b : fgp)
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<int>(b);
        std::cout << std::dec << std::endl;
    }

    BN_free(c_pub_key);
    return true;
}

bool handle_client_request(
    ClientConnection& c, int serv_sockfd, int conn_sockfd,
    std::array<uint8_t, DH_SHARED_KEY_BYTES>& c_shared_key,
    std::array<uint8_t, DH_SHARED_KEY_BYTES>& s_shared_key) {
    SecureReader r(conn_sockfd, c_shared_key);
    if (!r.get_chunk()) return false;

    uint8_t packet_type;
    if (!r.get_u8(packet_type)) return false;

    switch (static_cast<RequestType>(packet_type)) {
        case RequestType::MSG: {
            std::string dest_username, msg;
            if (!r.get_string(dest_username, MAX_USERNAME_LEN)) return false;
            if (!r.get_string(msg, MAX_MSG_LEN)) return false;

            std::cout << c.username << " -> " << dest_username << std::endl;
            std::cout << "'" << msg << "'" << std::endl;

            SecureWriter w(s_shared_key);
            w.put_u8(static_cast<uint8_t>(RequestType::MSG));
            w.put_string(dest_username);
            w.put_string(msg);
            if (!w.send(serv_sockfd)) return false;
        } break;
        case RequestType::WHO: {
            SecureWriter w(s_shared_key);
            w.put_u8(static_cast<uint8_t>(RequestType::WHO));
            if (!w.send(serv_sockfd)) return false;
        } break;
    }

    return true;
}

bool handle_server_response(
    ClientConnection& c, int serv_sockfd, int conn_sockfd,
    std::array<uint8_t, DH_SHARED_KEY_BYTES>& c_shared_key,
    std::array<uint8_t, DH_SHARED_KEY_BYTES>& s_shared_key) {

    SecureReader r(serv_sockfd, s_shared_key);
    if (!r.get_chunk()) return false;

    uint8_t packet_type;
    if (!r.get_u8(packet_type)) return false;

    switch (static_cast<ResponseType>(packet_type)) {
        case ResponseType::WHO: {
            SecureWriter w(c_shared_key);
            w.put_u8(static_cast<uint8_t>(ResponseType::WHO));

            uint32_t num_online;
            if (!r.get_u32(num_online)) return false;
            if (num_online > MAX_ONLINE) return false;
            w.put_u32(num_online);

            for (size_t i = 0; i < num_online; i++) {
                std::string username;
                if (!r.get_string(username, MAX_USERNAME_LEN)) return false;
                w.put_string(username);
            }

            if (!w.send(conn_sockfd)) return false;
        } break;
        case ResponseType::MSG: {
            std::string src_username, msg;
            if (!r.get_string(src_username, MAX_USERNAME_LEN)) return false;
            if (!r.get_string(msg, MAX_MSG_LEN)) return false;

            std::cout << src_username << " -> " << c.username << std::endl;
            std::cout << "'" << msg << "'" << std::endl;

            SecureWriter w(c_shared_key);
            w.put_u8(static_cast<uint8_t>(ResponseType::MSG));
            w.put_string(src_username);
            w.put_string(msg);
            if (!w.send(conn_sockfd)) return false;
        } break;
    }
    return true;
}

// acting as server for the client
// hardcoding 0.0.0.0:8080 here
ClientConnection connect_to_client() {
    int listener_sockfd;
    std::string my_ip_addr = "0.0.0.0";
    listener_sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    must(listener_sockfd != -1, "Creating socket");
    int opt = 1;
    must(setsockopt(listener_sockfd, SOL_SOCKET, SO_REUSEADDR, &opt,
                    sizeof(opt)) != -1,
         "Setting SO_REUSEADDR");
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(8080);
    must(inet_pton(AF_INET, my_ip_addr.c_str(), &addr.sin_addr) == 1,
         "Server IP address");
    must(bind(listener_sockfd, (sockaddr*)&addr, sizeof(addr)) != -1,
         "Binding socket");
    must(listen(listener_sockfd, 50) != -1, "Listening");

    ClientConnection c;
    sockaddr_in client_addr;
    socklen_t client_addrlen = sizeof(client_addr);
    int conn_sockfd =
        accept(listener_sockfd, (sockaddr*)&client_addr, &client_addrlen);
    if (conn_sockfd == -1) {
        std::perror("Accepting a client from the server queue");
        std::exit(1);
    }
    struct timeval tv{.tv_sec = 5, .tv_usec = 0};
    setsockopt(conn_sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    c.sockfd = conn_sockfd;
    c.ip_addr = get_ip_addr_str(client_addr);
    c.port = ntohs(client_addr.sin_port);
    return c;
}

void dh_w_client(ClientConnection& c) {
    BN_CTX* c_bn_ctx = BN_CTX_new();
    BIGNUM* c_priv_key = dh_gen_priv_key();
    BIGNUM* c_pub_key = dh_get_public(c_priv_key, c_bn_ctx);
    std::array<uint8_t, DH_SHARED_KEY_BYTES> c_shared_key;
    must(dh_handshake(c.sockfd, c_pub_key, c_priv_key, c_bn_ctx, c_shared_key),
         "DH handshake failed");
    c.shared_key = c_shared_key;
}

// auth: just accept and store username, password and send ack back
void get_client_username_pwd(ClientConnection& c) {
    SecureReader r(c.sockfd, c.shared_key);
    uint8_t auth_req;
    must(r.get_chunk(), "getting auth chunk");
    must(r.get_u8(auth_req), "getting auth type");
    must(r.get_string(c.username, MAX_USERNAME_LEN), "getting username");
    must(r.get_string(c.password, MAX_PASSWORD_LEN), "getting pwd");
}

int connect_to_server(const std::string& serv_ip_addr, int serv_port)
{
    int serv_sockfd;
    serv_sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    must(serv_sockfd != -1, "Creating socket");

    sockaddr_in serv_addr = {};
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(serv_port);
    must(inet_pton(AF_INET, serv_ip_addr.c_str(), &serv_addr.sin_addr) == 1,
         "IP Address given");
    must(connect(serv_sockfd, (sockaddr*)&serv_addr, sizeof(serv_addr)) == 0,
         "Connecting to server");
    return serv_sockfd;
}

std::array<uint8_t, DH_SHARED_KEY_BYTES> dh_w_server(int serv_sockfd) {
    BN_CTX* s_bn_ctx = BN_CTX_new();
    BIGNUM* s_priv_key = dh_gen_priv_key();
    BIGNUM* s_pub_key = dh_get_public(s_priv_key, s_bn_ctx);
    std::array<uint8_t, DH_SHARED_KEY_BYTES> s_shared_key;
    must(dh_handshake(serv_sockfd, s_pub_key, s_priv_key, s_bn_ctx,
                      s_shared_key),
         "DH Handshake Failed");
    return s_shared_key;
}

void auth_w_server(int serv_sockfd, ClientConnection c,
                   std::array<uint8_t, DH_SHARED_KEY_BYTES> s_shared_key) {
    AuthRequestType auth_req = AuthRequestType::LOGIN;

    SecureWriter w(s_shared_key);
    w.put_u8(static_cast<uint8_t>(auth_req));
    w.put_string(c.username);
    w.put_string(c.password);
    if (!w.send(serv_sockfd)) {
        std::cerr << "Couldn't send username+password" << std::endl;
        std::exit(1);
    }

    SecureReader r(serv_sockfd, s_shared_key);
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
    if (ack != AuthResponseType::SUCCESS) {
        std::cout << "Auth failed with real server" << std::endl;
        std::exit(1);
    }
}

int main(int argc, char* argv[]) {
    if (argc <= 2 || argc > 3 || std::string(argv[1]) == "-h" ||
        std::string(argv[1]) == "--help") {
        std::cerr << "Usage: " << argv[0] << " <ip> <port>" << std::endl;
        std::cerr << "  ip    server's ip addr" << std::endl;
        std::cerr << "  port  server's port" << std::endl;
        std::exit(argc < 2 || argc > 3);
    }

    std::string serv_ip_addr = "0.0.0.0";
    uint16_t serv_port;
    serv_ip_addr = argv[1];
    serv_port = std::atoi(argv[2]);

    ClientConnection c = connect_to_client();
    std::cout << "a client connected!" << std::endl;
    dh_w_client(c);
    get_client_username_pwd(c);
    std::cout << "got username " << c.username << " password " << c.password
              << " from client" << std::endl;

    // communication with the real server
    int serv_sockfd = connect_to_server(serv_ip_addr, serv_port);
    auto s_shared_key = dh_w_server(serv_sockfd);
    auth_w_server(serv_sockfd, c, s_shared_key);

    // tell to the client back that we've succeded authentication
    {
        SecureWriter w(c.shared_key);
        w.put_u8(static_cast<uint8_t>(AuthResponseType::SUCCESS));
        must(w.send(c.sockfd), "sending auth ack");
    }

    // now we have conn_sockfd for talking with client, serv_sockfd for with
    // real server
    pollfd fds[2] = {{c.sockfd, POLLIN, 0}, {serv_sockfd, POLLIN, 0}};
    while (true) {
        if (poll(fds, 2, -1) == -1) {
            std::perror("poll");
            break;
        }

        if (fds[0].revents & POLLIN) {
            // client sent smth
            if (!handle_client_request(c, serv_sockfd, c.sockfd, c.shared_key,
                                       s_shared_key)) {
                std::cerr << "Error handling request from client" << std::endl;
                break;
            }
        }
        if (fds[1].revents & POLLIN) {
            // real server sent smth
            if (!handle_server_response(c, serv_sockfd, c.sockfd, c.shared_key,
                                        s_shared_key)) {
                std::cerr << "Error handling response from server" << std::endl;
                break;
            }
        }
    }

    // we're done
    close(serv_sockfd);
    close(c.sockfd);
}
