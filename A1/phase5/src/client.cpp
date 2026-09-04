#include <openssl/x509.h>
#include <openssl/crypto.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <iostream>
#include <poll.h>
#include <openssl/evp.h>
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
        int ret = poll(fds, 2, 1000);  // wakes up every 1000ms
        if (ret == -1) {
            std::perror("poll");
            break;
        }

        if (fds[0].revents & POLLIN)
            if (!handle_stdin()) status = ConnStatus::DISCONNECTED;
        if (fds[1].revents & POLLIN)
            if (!handle_response()) status = ConnStatus::DISCONNECTED;

        check_keys();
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
                if (!dispatch_msg(msg)) return false;
        } else if (line.starts_with("/chat ")) {
            chat_partner = line.substr(6);
        } else if (line == "/who") {
            if (!send_who()) return false;
        } else if (line == "/quit") {
            quit();
        } else if (line.starts_with("/e2e ")) {
            std::string peer = line.substr(5);
            if (!start_e2e_handshake(peer)) return false;
        } else if (!dispatch_msg(line)) {
            return false;
        }
    } while (status == ConnStatus::CONNECTED &&
             std::cin.rdbuf()->in_avail() > 0);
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

bool Client::start_e2e_handshake(const std::string& peer) {
    if (peers.contains(peer) && peers[peer].pending) return true;

    // generate new pub, priv key, send the relevant E2E_INIT
    auto new_priv_key = dh_gen_priv_key();
    BIGNUM* new_pub_key = dh_get_public(new_priv_key, bn_ctx);
    std::vector<uint8_t> pub_bytes(BN_num_bytes(new_pub_key), 0);
    BN_bn2bin(new_pub_key, pub_bytes.data());
    BN_free(new_pub_key);
    if (!send_msg(peer, "__E2E_INIT__" +
                            std::string(pub_bytes.begin(), pub_bytes.end()))) {
        std::cerr << "E2E setup failed" << std::endl;
        BN_clear_free(new_priv_key);
        return false;
    }

    // now we update our map to denote pending handshake, and the newer keys
    PeerInfo &p = peers[peer];
    p.pending = true;
    p.pending_since = std::chrono::steady_clock::now();

    if (p.my_priv_key) BN_clear_free(p.my_priv_key);
    if (p.peer_pub_key) BN_free(p.peer_pub_key);
    p.my_priv_key = new_priv_key;
    p.peer_pub_key = nullptr;

    return true;
}

void Client::check_keys() {
    auto now = std::chrono::steady_clock::now();
    for (auto& [peer, p] : peers) {
        // a long pending negotiation
        if (p.pending) {
            auto pending_elapsed =
                std::chrono::duration_cast<std::chrono::seconds>(
                    now - p.pending_since)
                    .count();
            if (pending_elapsed >= E2E_PENDING_TIMEOUT_SECS) p.pending = false;
            continue;
        }

        // a long lived prev shared_key, fully wiping it from memory
        if (p.has_prev && now >= p.prev_expires) {
            OPENSSL_cleanse(p.prev_shared_key.data(), p.prev_shared_key.size());
            p.has_prev = false;
        }

        if (!p.valid) continue;
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                           now - p.last_rotated)
                           .count();
        if (elapsed >= E2E_REKEY_INTERVAL_SECS) start_e2e_handshake(peer);
    }
}

bool Client::handle_e2e_init(const std::string& src_username,
                             const std::string& msg) {
    if (peers.contains(src_username) && peers[src_username].pending) {
        if (username < src_username) return true;
        else peers[src_username].pending = false;
    }

    PeerInfo p;
    std::vector<uint8_t> peer_pubkey_bytes(msg.begin() + strlen("__E2E_INIT__"),
                                           msg.end());
    p.peer_pub_key = BN_new();
    if (!BN_bin2bn(peer_pubkey_bytes.data(), peer_pubkey_bytes.size(),
                   p.peer_pub_key)) {
        BN_free(p.peer_pub_key);
        std::cerr << "E2E INIT, peer pubkey reception failed" << std::endl;
        return true;
    }

    p.my_priv_key = dh_gen_priv_key();
    BIGNUM* my_pub_key = dh_get_public(p.my_priv_key, bn_ctx);

    if (!dh_get_shared_key(p.peer_pub_key, p.my_priv_key, p.shared_key,
                           bn_ctx)) {
        std::cerr << "E2E INIT: DH shared key derivation failed" << std::endl;
        BN_free(my_pub_key);
        BN_free(p.peer_pub_key);
        BN_clear_free(p.my_priv_key);
        return true;
    }

    std::vector<uint8_t> pub_bytes(BN_num_bytes(my_pub_key), 0);
    BN_bn2bin(my_pub_key, pub_bytes.data());
    BN_free(my_pub_key);

    auto now = std::chrono::steady_clock::now();
    if (peers.contains(src_username)) {
        PeerInfo& old_p = peers[src_username];
        // still keep the older shared key for messages recently sent but only
        // works for GRACE_SECS, any msg arriving after that will fail.
        if (old_p.valid) {
            p.prev_shared_key = old_p.shared_key;
            p.has_prev = true;
            p.prev_expires =
                now + std::chrono::seconds(E2E_PREV_KEY_GRACE_SECS);
        }
        if (old_p.peer_pub_key) BN_free(old_p.peer_pub_key);
        if (old_p.my_priv_key) BN_clear_free(old_p.my_priv_key);
    }

    // ACK after we have setup the key
    send_msg(src_username,
             "__E2E_ACK__" + std::string(pub_bytes.begin(), pub_bytes.end()));

    p.valid = true;
    p.pending = false;
    p.last_rotated = now;
    peers[src_username] = p;
    std::cout << "E2E setup with " << src_username
              << ". Fingerprint: " << std::endl;
    print_fgp(p.shared_key);
    print_timestamp();
    return true;
}

bool Client::handle_e2e_ack(const std::string& src_username,
                            const std::string& msg) {
    // ack can't come if we didn't send init, and if we sent we'd be pending
    if (!peers.contains(src_username) || !peers[src_username].pending)
        return true;

    PeerInfo& p = peers[src_username];
    std::vector<uint8_t> peer_pubkey_bytes(msg.begin() + strlen("__E2E_ACK__"),
                                           msg.end());

    if (p.peer_pub_key) BN_free(p.peer_pub_key);
    p.peer_pub_key = BN_new();
    if (!BN_bin2bn(peer_pubkey_bytes.data(), peer_pubkey_bytes.size(),
                   p.peer_pub_key)) {
        std::cerr << "E2E ACK: Bad peer pubkey" << std::endl;
        p.pending = false;
        return true;
    }

    std::array<uint8_t, DH_SHARED_KEY_BYTES> old_key = p.shared_key;
    bool had_valid = p.valid;

    if (!dh_get_shared_key(p.peer_pub_key, p.my_priv_key, p.shared_key,
                           bn_ctx)) {
        std::cerr << "E2E ACK: DH shared key derivation failed" << std::endl;
        p.pending = false;
        return true;
    }
    auto now = std::chrono::steady_clock::now();
    if (had_valid) {
        p.prev_shared_key = old_key;
        p.has_prev = true;
        p.prev_expires = now + std::chrono::seconds(E2E_PREV_KEY_GRACE_SECS);
    }
    p.valid = true;
    p.pending = false;
    p.last_rotated = now;

    std::cout << "E2E setup with " << src_username
              << ". Fingerprint: " << std::endl;
    print_fgp(p.shared_key);
    print_timestamp();

    return true;
}

bool Client::handle_e2e_msg(const std::string& src_username,
                            const std::string& msg) {
    if (!peers.contains(src_username) || !peers[src_username].valid) {
        std::cerr << "got an e2e msg from " << src_username
                  << " but haven't setup e2e with it" << std::endl;
        return true;
    }

    // try old shared key also, maybe older messages were stuck in-flight
    PeerInfo& p = peers[src_username];
    std::vector<uint8_t> msg_bytes(msg.begin() + strlen("__E2E_MSG__"),
                                   msg.end());
    std::vector<uint8_t> decrypted_bytes;
    bool ok = aes_gcm_decrypt(msg_bytes, p.shared_key, decrypted_bytes);
    if (!ok && p.has_prev)
        ok = aes_gcm_decrypt(msg_bytes, p.prev_shared_key, decrypted_bytes);
    if (!ok) {
        std::cerr << "E2E msg decryption failed" << std::endl;
        return true;
    }

    std::string decrypted(decrypted_bytes.begin(), decrypted_bytes.end());
    std::cout << "E2E Message from " << src_username << ": " << std::endl;
    std::cout << "'" << decrypted << "'" << std::endl;
    return true;
}

bool Client::handle_msg_response(SecureReader& r) {
    std::string src_username, msg;
    if (!r.get_string(src_username, MAX_USERNAME_LEN)) return false;
    if (!r.get_string(msg, MAX_MSG_LEN)) return false;

    if (msg.starts_with("__E2E_INIT__")) {
        if (!handle_e2e_init(src_username, msg)) return false;
    } else if (msg.starts_with("__E2E_ACK__")) {
        if (!handle_e2e_ack(src_username, msg)) return false;
    } else if (msg.starts_with("__E2E_MSG__")) {
        if (!handle_e2e_msg(src_username, msg)) return false;
    } else {
        std::cout << "Plain Message from " << src_username << ": " << std::endl;
        std::cout << "'" << msg << "'" << std::endl;
    }
    return true;
}

bool Client::dispatch_msg(const std::string& msg) {
    if (peers.contains(chat_partner) && peers[chat_partner].valid) {
        std::vector<uint8_t> encrypted_bytes, msg_bytes(msg.begin(), msg.end());
        if (!aes_gcm_encrypt(msg_bytes, peers[chat_partner].shared_key,
                             encrypted_bytes))
            return false;
        return send_msg(chat_partner,
                        "__E2E_MSG__" + std::string(encrypted_bytes.begin(),
                                                    encrypted_bytes.end()));
    }
    return send_msg(chat_partner, msg);
}

bool Client::send_msg(const std::string& dest_username,
                      const std::string& msg) {
    SecureWriter w(shared_key);
    w.put_u8(static_cast<uint8_t>(RequestType::MSG));
    w.put_string(dest_username);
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
