#include "common.hpp"
#include "pki.hpp"

X509* load_cert(const std::string& path) {
    FILE *f = fopen(path.c_str(), "r");
    must(f != nullptr, "Opening cert file");
    X509 *cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    must(cert != nullptr, "Parsing cert file");
    return cert;
}

EVP_PKEY* load_key(const std::string& path) {
    FILE *f = fopen(path.c_str(), "r");
    must(f != nullptr, "Opening key file");
    EVP_PKEY *cert = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    fclose(f);
    must(cert != nullptr, "Parsing key file");
    return cert;
}

bool verify_signature(std::vector<uint8_t>& data, std::vector<uint8_t>& sig,
                      EVP_PKEY* pubkey) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    bool ok = EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr,
                                   pubkey) == 1 &&
              EVP_DigestVerify(ctx, sig.data(), sig.size(), data.data(),
                               data.size()) == 1;

    EVP_MD_CTX_free(ctx);
    return ok;
}

bool sign_data(const std::vector<uint8_t>& data, EVP_PKEY* signing_key,
               std::vector<uint8_t>& sig_out) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    size_t sig_len = 0;
    bool ok =
        EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, signing_key) ==
            1 &&
        EVP_DigestSign(ctx, nullptr, &sig_len, data.data(), data.size()) == 1;
    if (ok) {
        sig_out.resize(sig_len);
        ok = EVP_DigestSign(ctx, sig_out.data(), &sig_len, data.data(),
                            data.size()) == 1;
        sig_out.resize(sig_len);
    }

    EVP_MD_CTX_free(ctx);
    return ok;
}

X509* parse_and_verify_cert(const std::vector<uint8_t>& cert_bytes,
                            X509* ca_cert, const std::string& expected_cn) {
    const uint8_t* p = cert_bytes.data();
    X509* cert = d2i_X509(nullptr, &p, cert_bytes.size());
    if (!cert) return nullptr;

    X509_STORE* store = X509_STORE_new();
    X509_STORE_add_cert(store, ca_cert);
    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, store, cert, nullptr);

    bool ok = X509_verify_cert(ctx) == 1;  // checks signature + validity dates

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);

    if (ok) {
        char cn[256];
        X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName,
                                  cn, sizeof(cn));
        ok = expected_cn == cn;
    }

    if (!ok) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

std::vector<uint8_t> cert_to_der(X509* cert) {
    uint8_t* buf = nullptr;
    int len = i2d_X509(cert, &buf);
    std::vector<uint8_t> der(buf, buf + len);
    OPENSSL_free(buf);
    return der;
}
