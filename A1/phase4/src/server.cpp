#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <unistd.h>
#include <iomanip>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "server.hpp"
#include "crypto.hpp"
#include "common.hpp"
#include "dh.hpp"
#include "pki.hpp"

Server::Server(uint16_t port, std::string cred_file)
    : Server("0.0.0.0", port, cred_file) {
}

Server::Server(std::string ip_addr, uint16_t port, std::string cred_file)
    : cred_file(cred_file) {
    sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    must(sockfd != -1, "Creating socket");

    int opt = 1;
    must(setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != -1,
         "Setting SO_REUSEADDR");

    addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    must(inet_pton(AF_INET, ip_addr.c_str(), &addr.sin_addr) == 1,
         "Server IP address");
    must(bind(sockfd, (sockaddr*)&addr, sizeof(addr)) != -1, "Binding socket");
    must(listen(sockfd, 50) != -1, "Listening");

    server_cert = load_cert("pki/server.crt");
    signing_key = load_key("pki/server.key");
    server_cert_der = cert_to_der(server_cert);

    bn_ctx = BN_CTX_new();
    priv_key = dh_gen_priv_key();
    pub_key = dh_get_public(priv_key, bn_ctx);

    std::ifstream in(cred_file);
    if (in) {
        std::string uname, hex;
        while (in >> uname >> hex) {
            if (hex.size() != PW_HASH_BYTES * 2) continue;
            PWHash h;
            for (int i = 0; i < PW_HASH_BYTES; i++)
                h[i] = static_cast<uint8_t>(
                    std::stoul(hex.substr(i * 2, 2), nullptr, 16));
            creds[uname] = h;
        }
    }
}

Server::~Server() {
    X509_free(server_cert);
    EVP_PKEY_free(signing_key);
    BN_CTX_free(bn_ctx);
    close(sockfd);
}

void Server::start() {
    sockaddr_in client_addr;
    socklen_t client_addrlen = sizeof(client_addr);

    std::vector<pollfd> fds = {{sockfd, POLLIN, 0}};
    while (true) {
        poll(fds.data(), fds.size(), -1);

        if (fds[0].revents & POLLIN) {
            int conn_sockfd =
                accept(sockfd, (sockaddr*)&client_addr, &client_addrlen);
            if (conn_sockfd == -1) {
                std::perror("Accepting a client from the server queue");
                continue;
            }

            // making sure we don't block for a client for too long
            // we're not doing any async/multi-threading so this is
            // crucial. hopefully this is realistic
            struct timeval tv { .tv_sec = 5, .tv_usec = 0 };
            setsockopt(conn_sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            if (handle_new_conn(conn_sockfd, client_addr))
                fds.push_back({conn_sockfd, POLLIN, 0});
            else close(conn_sockfd);
        }

        for (size_t i = 1; i < fds.size();) {
            if (!(fds[i].revents & POLLIN)) {
                ++i;
                continue;
            }

            ClientConnection &conn = fd_to_client[fds[i].fd];
            bool alive = handle_request(conn);
            if (!alive) {
                int fd = fds[i].fd;
                close(fd);
                username_to_fd.erase(conn.username);
                fd_to_client.erase(fd);
                fds.erase(fds.begin() + i);
                continue;
            }
            ++i;
        }
    }
}

bool Server::handle_new_conn(int conn_sockfd, sockaddr_in client_addr) {
    std::string client_addr_str = get_ip_addr_str(client_addr);
    std::cout << "got a client! " << client_addr_str << ":"
              << ntohs(client_addr.sin_port) << std::endl;

    if (fd_to_client.size() >= MAX_ONLINE) return false;

    ClientConnection c;
    c.sockfd = conn_sockfd;
    c.ip_addr = client_addr_str;
    c.port = ntohs(client_addr.sin_port);
    if (!dh_handshake(c)) return false;
    if (!handle_auth(c)) return false;

    username_to_fd[c.username] = conn_sockfd;
    fd_to_client[conn_sockfd] = std::move(c);
    return true;
}

bool Server::dh_send_pubkey(ClientConnection& c) {
    // send cert first, contains server's signing_pubkey
    {
        Writer w;
        w.put_bytes(server_cert_der);
        if (!w.send(c.sockfd)) return false;
    }

    // sign dh pubkey and send
    std::vector<uint8_t> pubkey_bytes(BN_num_bytes(pub_key), 0);
    BN_bn2bin(pub_key, pubkey_bytes.data());
    std::vector<uint8_t> pubkey_sign;
    if (!sign_data(pubkey_bytes, signing_key, pubkey_sign)) return false;

    {
        Writer w;
        w.put_bytes(pubkey_bytes);
        w.put_bytes(pubkey_sign);
        if (!w.send(c.sockfd)) return false;
    }

    return true;
}

bool Server::dh_handshake(ClientConnection& c) {
    if (!dh_send_pubkey(c)) return false;

    // get the client's pub key
    Reader r(c.sockfd);
    std::vector<uint8_t> c_pub_str;
    if (!r.get_bytes(c_pub_str, DH_MAX_PUB_KEY_BYTES)) return false;
    
    BIGNUM* c_pubkey = BN_new();
    if (!BN_bin2bn(c_pub_str.data(), c_pub_str.size(), c_pubkey)) {
        BN_free(c_pubkey);
        return false;
    }

    if (!dh_get_shared_key(c_pubkey, priv_key, c.shared_key, bn_ctx)) {
        BN_free(c_pubkey);
        return false;
    }

    print_fgp(c.shared_key);

    BN_free(c_pubkey);
    return true;
}

bool Server::handle_auth(ClientConnection& c) {
    SecureReader r(c.sockfd, c.shared_key);
    if (!r.get_chunk()) return false;
    
    uint8_t auth_req;
    if (!r.get_u8(auth_req)) return false;

    std::string username;
    if (!r.get_string(username, MAX_USERNAME_LEN)) return false;

    std::string password;
    if (!r.get_string(password, MAX_PASSWORD_LEN)) return false;

    c.username = username;
    c.pw_hash = hash_password(password);

    std::cout << "'" << username << "' entered" << std::endl;

    switch (static_cast<AuthRequestType>(auth_req)) {
        case AuthRequestType::SIGNUP: return handle_signup(c);
        case AuthRequestType::LOGIN: return handle_login(c);
    }
    return false;
}

bool Server::handle_signup(const ClientConnection& c) {
    SecureWriter w(c.shared_key);
    if (username_to_fd.contains(c.username) or creds.contains(c.username)) {
        w.put_u8(static_cast<uint8_t>(AuthResponseType::FAILURE));
        w.send(c.sockfd);
        return false;
    }

    creds[c.username] = c.pw_hash;

    // sync to cred_file
    std::ofstream out(cred_file, std::ios::app);
    if (!out) {
        std::cerr << "Couldn't open cred file for writing" << std::endl;
    } else {
        out << c.username << " ";
        for (uint8_t b : c.pw_hash)
            out << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<int>(b);
        out << std::dec << "\n";
    }

    w.put_u8(static_cast<uint8_t>(AuthResponseType::SUCCESS));
    w.send(c.sockfd);
    return false;
}

bool Server::handle_login(const ClientConnection& c) {
    SecureWriter w(c.shared_key);
    if (username_to_fd.contains(c.username) or !creds.contains(c.username) or
        creds[c.username] != c.pw_hash) {
        w.put_u8(static_cast<uint8_t>(AuthResponseType::FAILURE));
        w.send(c.sockfd);
        return false;
    }

    w.put_u8(static_cast<uint8_t>(AuthResponseType::SUCCESS));
    return w.send(c.sockfd);
}

bool Server::handle_request(ClientConnection& c) {
    SecureReader r(c.sockfd, c.shared_key);
    if (!r.get_chunk()) return false;
    uint8_t packet_type;
    if (!r.get_u8(packet_type)) return false;

    switch (static_cast<RequestType>(packet_type)) {
        case RequestType::MSG:
            if (!handle_msg_request(c, r)) return false;
            break;
        case RequestType::WHO:
            if (!handle_who_request(c, r)) return false;
            break;
        default: {
            std::cerr << "Unknown msg type " << static_cast<int>(packet_type)
                      << std::endl;
        } break;
    }

    return true;
}

bool Server::handle_msg_request(ClientConnection& c, SecureReader& r) {
    //
    // received msg from client format:
    // [ dest_username_len (4B) ] [ dest username ]
    // [ msg_len (4B) ] [ msg ]
    //

    std::string dest_username, msg;
    if (!r.get_string(dest_username, MAX_USERNAME_LEN)) return false;
    if (!r.get_string(msg, MAX_MSG_LEN)) return false;

    if (dest_username.empty()) {
        std::cerr << c.username << " hasn't set their chat partner, pls inform"
                  << std::endl;
        return true;
    }

    std::cout << c.username << " -> " << dest_username << std::endl;
    std::cout << "'" << msg << "'" << std::endl;

    //
    // msg sent to client format:
    // ResponseType (MSG here)
    // [ src username len (4B) ] [ src username ]
    // [ msg_len (4B) ] [ msg ]
    //

    if (!username_to_fd.contains(dest_username)) {
        std::cerr << dest_username << " isn't online " << std::endl;
        return true;
    }
    int dest_fd = username_to_fd[dest_username];
    if (!fd_to_client.contains(dest_fd)) {
        std::cerr << dest_username << "'s fd: " << dest_fd
                  << " is absent in fd_to_client" << std::endl;
        return true;
    }

    SecureWriter w(fd_to_client[dest_fd].shared_key);
    w.put_u8(static_cast<uint8_t>(ResponseType::MSG));
    w.put_string(c.username);
    w.put_string(msg);
    if (!w.send(dest_fd))
        // an error here means dest fd is down, nothing wrong with sender
        std::cerr << "Couldn't deliver the message from " << c.username
                  << " to " << dest_username << std::endl;

    return true;
}

bool Server::handle_who_request(ClientConnection& c, SecureReader&) {

    //
    // msg format:
    // ResponseType (who here)
    // #entries (4B)
    // [ entry_len (4B) ] [ username ]
    // ...
    //

    SecureWriter w(c.shared_key);
    w.put_u8(static_cast<uint8_t>(ResponseType::WHO));
    w.put_u32(fd_to_client.size());
    for (auto&& [fd, client] : fd_to_client)
        w.put_string(client.username);
    return w.send(c.sockfd);
}

int main(int argc, char* argv[]) {
    if (argc < 2 || argc > 3 || std::string(argv[1]) == "-h" ||
        std::string(argv[1]) == "--help") {
        std::cerr << "Usage: " << argv[0] << " [ip] <port>" << std::endl;
        std::cerr << "  ip    address to bind to (default: 0.0.0.0)"
                  << std::endl;
        std::cerr << "  port  port to listen on" << std::endl;
        std::exit(argc < 2 || argc > 3);
    }

    std::string ip = "0.0.0.0";
    uint16_t port;
    if (argc == 2) {
        port = std::atoi(argv[1]);
    } else {
        ip = argv[1];
        port = std::atoi(argv[2]);
    }

    Server server(ip, port, "bin/passwd");
    server.start();
}
