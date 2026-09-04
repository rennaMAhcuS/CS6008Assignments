#pragma once

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <string>
#include <vector>

constexpr int MAX_CERT_BYTES = 1024 * 1024;
constexpr int MAX_SIG_BYTES = 1024 * 1024;
constexpr const char *SERVER_CN = "chatserver";

X509* load_cert(const std::string& path);
EVP_PKEY* load_key(const std::string& path);

bool verify_signature(std::vector<uint8_t>& data, std::vector<uint8_t>& sig,
                      EVP_PKEY* pubkey);

bool sign_data(const std::vector<uint8_t>& data, EVP_PKEY* signing_key,
               std::vector<uint8_t>& sig_out);

X509* parse_and_verify_cert(const std::vector<uint8_t>& cert_bytes,
                            X509* ca_cert, const std::string& expected_cn);

std::vector<uint8_t> cert_to_der(X509* cert);
