#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <iostream>
#include <vector>
#include <unistd.h>
#include "server.hpp"
#include "common.hpp"

Server::Server(uint16_t port) : Server("0.0.0.0", port) {}

Server::Server(std::string ip_addr, uint16_t port) {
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
}

Server::~Server() {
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

    Reader r(conn_sockfd);
    std::string username;
    if (!r.get_string(username, MAX_USERNAME_LEN)) return false;
    std::cout << "'" << username << "' entered" << std::endl;

    Writer w;
    if (username_to_fd.contains(username)) {
        w.put_u8(static_cast<uint8_t>(ConnAck::USERNAME_TAKEN));
        w.send(conn_sockfd);
        return false;
    }

    w.put_u8(static_cast<uint8_t>(ConnAck::OK));
    if (!w.send(conn_sockfd)) return false;

    ClientConnection c{
        .sockfd = conn_sockfd,
        .ip_addr = client_addr_str,
        .port = ntohs(client_addr.sin_port),
        .username = username,
    };
    username_to_fd[username] = conn_sockfd;
    fd_to_client[conn_sockfd] = std::move(c);
    return true;
}

bool Server::handle_request(ClientConnection& c) {
    Reader r(c.sockfd);
    uint8_t packet_type;
    if (!r.get_u8(packet_type)) return false;

    switch (static_cast<RequestType>(packet_type)) {
        case RequestType::MSG:
            if (!handle_msg_request(c)) return false;
            break;
        case RequestType::WHO:
            if (!handle_who_request(c)) return false;
            break;
        default: {
            std::cerr << "Unknown msg type "
                      << static_cast<uint8_t>(packet_type) << std::endl;
        } break;
    }

    return true;
}

bool Server::handle_msg_request(ClientConnection& c) {
    //
    // received msg from client format:
    // [ dest_username_len (4B) ] [ dest username ]
    // [ msg_len (4B) ] [ msg ]
    //

    std::string dest_username, msg;
    Reader r(c.sockfd);
    if (!r.get_string(dest_username, MAX_USERNAME_LEN)) return false;
    if (!r.get_string(msg, MAX_MSG_LEN)) return false;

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

    Writer w;
    w.put_u8(static_cast<uint8_t>(ResponseType::MSG));
    w.put_string(c.username);
    w.put_string(msg);
    if (!w.send(dest_fd))
        // an error here means dest fd is down, nothing wrong with sender
        std::cerr << "Couldn't deliver the message from " << c.username
                  << " to " << dest_username << std::endl;

    return true;
}

bool Server::handle_who_request(ClientConnection& c) {

    //
    // msg format:
    // ResponseType (who here)
    // #entries (4B)
    // [ entry_len (4B) ] [ username ]
    // ...
    //

    Writer w;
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

    Server server(ip, port);
    server.start();
}
