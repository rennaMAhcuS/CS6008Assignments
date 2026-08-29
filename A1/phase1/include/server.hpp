#pragma once
#include <netinet/in.h>
#include <string>
#include <cstdint>
#include <unordered_map>

struct ClientConnection {
    int sockfd;
    std::string ip_addr;
    uint16_t port;
    std::string username;
};

class Server {
public:
    Server(uint16_t port);
    Server(std::string ip, uint16_t port);
    ~Server();

    void start();

private:
    int sockfd;
    sockaddr_in addr;
    
    std::unordered_map<std::string, int> username_to_fd;
    std::unordered_map<int, ClientConnection> fd_to_client;

    // in all these, a false return means client disconnected
    bool handle_new_conn(int conn_sockfd, sockaddr_in client_addr);
    bool handle_request(ClientConnection&);
    bool handle_who_request(ClientConnection&);
    bool handle_msg_request(ClientConnection&);
};
