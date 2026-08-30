#pragma once
#include <netinet/in.h>
#include <cstdint>
#include <string>

enum class ConnStatus : uint8_t {
    CONNECTED = 0,
    DISCONNECTED = 1,
};

class Client {
public:
    Client(std::string server_ip, uint16_t server_port, std::string username);
    ~Client();

    void run();
private:
    int sockfd;
    sockaddr_in serv_addr;
    std::string username;
    std::string chat_partner;
    bool manual_quit = false;
    ConnStatus status = ConnStatus::DISCONNECTED;

    // in all these a false return means server got disconnected
    bool handle_stdin();
    bool handle_response();
    bool handle_who_response();
    bool handle_msg_response();

    bool send_msg(std::string msg);
    bool send_who();
    void quit();
};
