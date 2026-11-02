#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <string>

static int dial(const char* host, const char* port) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host, port, &hints, &res) != 0) {
        fprintf(stderr, "cannot resolve %s:%s\n", host, port);
        exit(1);
    }
    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd >= 0 && connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    if (fd < 0) {
        fprintf(stderr, "cannot connect to %s:%s\n", host, port);
        exit(1);
    }
    return fd;
}

static void send_all(int fd, const std::string& s) {
    size_t off = 0;
    while (off < s.size()) {
        ssize_t n = send(fd, s.data() + off, s.size() - off, 0);
        if (n <= 0) exit(1);
        off += n;
    }
}

static std::string recv_line(int fd) {
    std::string line;
    char c;
    while (recv(fd, &c, 1, 0) == 1 && c != '\n') line.push_back(c);
    return line;
}

static std::string field(const std::string& json, const std::string& key) {
    size_t p = json.find("\"" + key + "\"");
    if (p == std::string::npos) return "";
    p = json.find(':', p);
    if (p == std::string::npos) return "";
    p++;
    while (p < json.size() && (json[p] == ' ' || json[p] == '"')) p++;
    std::string val;
    while (p < json.size() && json[p] != '"' && json[p] != ',' &&
           json[p] != '}')
        val.push_back(json[p++]);
    return val;
}

int main(int argc, char** argv) {
    const char* host = argc > 1 ? argv[1] : "127.0.0.1";
    const char* port = argc > 2 ? argv[2] : "9000";
    std::string target = argc > 3 ? argv[3] : "bob";
    int max_requests = argc > 4 ? atoi(argv[4]) : 50;

    std::string request =
        "{\"type\":\"fetch_bundle\",\"user\":\"" + target + "\"}\n";
    int consumed = 0;

    for (int i = 0; i < max_requests; i++) {
        int fd = dial(host, port);
        send_all(fd, request);
        std::string resp = recv_line(fd);
        close(fd);

        if (field(resp, "type") == "bundle") {
            consumed++;
            printf("fetch #%d -> OPK id=%s consumed; remaining count=%s\n", i,
                   field(resp, "opk_id").c_str(), field(resp, "count").c_str());
        } else {
            printf("fetch #%d -> DENIED: %s\n", i, field(resp, "err").c_str());
            printf(
                "\nInventory exhausted after %d prekey(s). While '%s' is "
                "offline, "
                "no honest client can start a new session.\n",
                consumed, target.c_str());
            return 0;
        }
    }

    printf("\nStopped after %d requests without exhaustion.\n", max_requests);
    return 0;
}
