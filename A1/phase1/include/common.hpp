#pragma once
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

constexpr int MAX_USERNAME_LEN = 10;
constexpr int MAX_MSG_LEN = 1024;
constexpr int MAX_ONLINE = 10;

enum class ConnAck : uint8_t {
    OK = 0,
    USERNAME_TAKEN = 1,
};

enum class RequestType : uint8_t {
    MSG = 0,
    WHO = 1,
};

enum class ResponseType : uint8_t { MSG = 0, WHO = 1 };

inline bool write_exact(int fd, std::span<const std::byte> buf) {
    size_t sent = 0;
    while (sent < buf.size()) {
        ssize_t w =
            send(fd, buf.data() + sent, buf.size() - sent, MSG_NOSIGNAL);
        if (w <= 0) return false;
        sent += w;
    }
    return true;
}

inline bool read_exact(int fd, std::span<std::byte> buf) {
    size_t got = 0;
    while (got < buf.size()) {
        ssize_t r = recv(fd, buf.data() + got, buf.size() - got, 0);
        if (r <= 0) return false;
        got += r;
    }
    return true;
}

class Reader {
    int fd;

   public:
    Reader(int fd) : fd(fd) {
    }
    bool get_u8(uint8_t& out) {
        return read_exact(fd, as_writable_bytes(std::span(&out, 1)));
    }
    bool get_u32(uint32_t& out) {
        uint32_t be;
        if (!read_exact(fd, as_writable_bytes(std::span(&be, 1)))) return false;
        out = be32toh(be);
        return true;
    }
    bool get_string(std::string& out, uint32_t max_len) {
        uint32_t len;
        if (!get_u32(len) or len > max_len) return false;
        out.resize(len);
        return read_exact(fd,
                          as_writable_bytes(std::span(out.data(), out.size())));
    }
};

class Writer {
    std::vector<std::byte> buf;

   public:
    void put_u8(uint8_t v) {
        buf.push_back(std::byte(v));
    }
    void put_u32(uint32_t v) {
        uint32_t be = htobe32(v);
        auto b = std::as_bytes(std::span(&be, 1));
        buf.insert(buf.end(), b.begin(), b.end());
    }
    void put_string(const std::string& s) {
        put_u32(s.size());
        auto b = std::as_bytes(std::span(s.data(), s.size()));
        buf.insert(buf.end(), b.begin(), b.end());
    }
    bool send(int fd) const {
        return write_exact(fd, std::span(buf));
    }
};

inline std::string get_ip_addr_str(sockaddr_in addr) {
    char addr_str[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &addr.sin_addr, addr_str, INET_ADDRSTRLEN) == NULL)
        return "";
    return addr_str;
}

inline void must(bool ok, const char* what) {
    if (!ok) {
        std::perror(what);
        std::exit(1);
    }
}
