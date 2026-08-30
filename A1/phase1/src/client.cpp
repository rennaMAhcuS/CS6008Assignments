#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <iostream>
#include <poll.h>
#include "common.hpp"
#include "client.hpp"

Client::Client(std::string serv_ip_addr, uint16_t serv_port,
               std::string username)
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

    Writer w;
    w.put_string(username);
    if (!w.send(sockfd)) {
        std::cerr << "Couldn't send username" << std::endl;
        std::exit(1);
    }

    Reader r(sockfd);
    uint8_t raw_ack;
    if (!r.get_u8(raw_ack)) {
        std::cerr << "Couldn't get connection ACK from server" << std::endl;
        std::exit(1);
    }
    ConnAck ack = static_cast<ConnAck>(raw_ack);

    switch (ack) {
        case ConnAck::OK: {
            status = ConnStatus::CONNECTED;
            std::cout << "Connected to the server!" << std::endl;
        } break;
        case ConnAck::USERNAME_TAKEN: {
            status = ConnStatus::DISCONNECTED;
            std::cout << "Username already taken" << std::endl;
        } break;
        default:
            status = ConnStatus::DISCONNECTED;
            std::cout << "Unknown server ack: " << static_cast<uint8_t>(ack)
                      << std::endl;
    }
}

Client::~Client() {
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

bool Client::handle_stdin() {
    std::string line;
    if (!std::getline(std::cin, line)) return true;

    if (line.starts_with("@") and line.size() > 1) {
        size_t sp = line.find(' ');
        std::string partner =
            line.size() > 1
                ? line.substr(
                      1, sp == std::string::npos ? std::string::npos : sp - 1)
                : "";
        std::string msg = sp == std::string::npos ? "" : line.substr(sp + 1);
        if (!partner.empty()) chat_partner = partner;
        if (!msg.empty())
            if (!send_msg(msg)) return false;
    } else if (line.starts_with("/chat ")) {
        chat_partner = line.substr(6);
    } else if (line == "/who") {
        if (!send_who()) return false;
    } else if (line == "/quit") {
        quit();
    } else {
        if (!send_msg(line)) return false;
    }
    return true;
}

bool Client::handle_response() {
    Reader r(sockfd);

    uint8_t packet_type;
    if (!r.get_u8(packet_type)) return false;
    switch (static_cast<ResponseType>(packet_type)) {
        case ResponseType::WHO: return handle_who_response();
        case ResponseType::MSG: return handle_msg_response();
    }
    std::cerr << "Unknown response type: " << packet_type << std::endl;
    return true;
}

bool Client::handle_who_response() {
    Reader r(sockfd);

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

bool Client::handle_msg_response() {
    Reader r(sockfd);
    std::string src_username, msg;
    if (!r.get_string(src_username, MAX_USERNAME_LEN)) return false;
    if (!r.get_string(msg, MAX_MSG_LEN)) return false;

    std::cout << "Message from " << src_username << ": " << std::endl;
    std::cout << "'" << msg << "'" << std::endl;
    return true;
}

bool Client::send_msg(std::string msg) {
    Writer w;
    w.put_u8(static_cast<uint8_t>(RequestType::MSG));
    w.put_string(chat_partner);
    w.put_string(msg);
    return w.send(sockfd);
}

bool Client::send_who() {
    Writer w;
    w.put_u8(static_cast<uint8_t>(RequestType::WHO));
    return w.send(sockfd);
}

void Client::quit() {
    manual_quit = true;
    status = ConnStatus::DISCONNECTED;
}

int main(int argc, char* argv[]) {
    if (argc != 4) {
        std::cerr << "Usage: " << argv[0]
                  << " <server-ip> <server-port> <username>" << std::endl;
        std::exit(1);
    }

    Client client(argv[1], std::atoi(argv[2]), argv[3]);
    client.run();
}
