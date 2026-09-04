#pragma once
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/socket.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <span>
#include <string>
#include <vector>

constexpr int MAX_USERNAME_LEN = 10;
constexpr int MAX_PASSWORD_LEN = 10;
constexpr int MAX_MSG_LEN = 64 * 1024;
constexpr int MAX_ONLINE = 10;

enum class RequestType : uint8_t {
    MSG = 0,
    WHO = 1,
};
enum class ResponseType : uint8_t { MSG = 0, WHO = 1 };

enum class AuthRequestType : uint8_t { SIGNUP = 0, LOGIN = 1 };
enum class AuthResponseType : uint8_t { SUCCESS = 0, FAILURE = 1 };

inline bool write_exact(int fd, std::span<const uint8_t> buf) {
    size_t sent = 0;
    while (sent < buf.size()) {
        ssize_t w =
            send(fd, buf.data() + sent, buf.size() - sent, MSG_NOSIGNAL);
        if (w <= 0) return false;
        sent += w;
    }
    return true;
}

inline bool read_exact(int fd, std::span<uint8_t> buf) {
    size_t got = 0;
    while (got < buf.size()) {
        ssize_t r = recv(fd, buf.data() + got, buf.size() - got, 0);
        if (r <= 0) return false;
        got += r;
    }
    return true;
}

class Reader {
   protected:
    int fd;
    virtual bool fetch(std::span<uint8_t> buf) {
        return read_exact(fd, buf);
    }

   public:
    Reader(int fd) : fd(fd) {
    }
    virtual ~Reader() = default;

    bool get_u8(uint8_t& out) {
        return fetch(std::span(&out, 1));
    }

    bool get_u32(uint32_t& out) {
        uint32_t be;
        if (!fetch(std::span(reinterpret_cast<uint8_t*>(&be), sizeof(be))))
            return false;
        out = be32toh(be);
        return true;
    }

    bool get_string(std::string& out, uint32_t max_len) {
        uint32_t len;
        if (!get_u32(len) or len > max_len) return false;
        out.resize(len);
        return fetch(
            std::span(reinterpret_cast<uint8_t*>(out.data()), out.size()));
    }

    bool get_bytes(std::vector<uint8_t>& out, uint32_t max_len) {
        uint32_t len;
        if (!get_u32(len) or len > max_len) return false;
        out.resize(len);
        return fetch(
            std::span(reinterpret_cast<uint8_t*>(out.data()), out.size()));
    }
};

class Writer {
   protected:
    std::vector<uint8_t> buf;

   public:
    virtual ~Writer() = default;

    void put_u8(uint8_t v) {
        buf.push_back(v);
    }

    void put_u32(uint32_t v) {
        uint32_t be = htobe32(v);
        auto b = std::span(reinterpret_cast<uint8_t*>(&be), sizeof(be));
        buf.insert(buf.end(), b.begin(), b.end());
    }

    void put_string(const std::string& s) {
        put_u32(s.size());
        auto b = std::span(s.data(), s.size());
        buf.insert(buf.end(), b.begin(), b.end());
    }

    void put_bytes(std::span<const uint8_t> data) {
        put_u32(data.size());
        buf.insert(buf.end(), data.begin(), data.end());
    }

    virtual bool send(int fd) {
        bool ret = write_exact(fd, std::span(buf));
        buf.clear();
        return ret;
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

inline void print_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::cout << std::put_time(std::localtime(&t), "%Y-%m-%d %H:%M:%S")
              << std::endl;
}
