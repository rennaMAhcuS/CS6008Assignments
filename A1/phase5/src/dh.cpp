#include "dh.hpp"
#include <openssl/evp.h>
#include <iostream>
#include <vector>

static void must_ssl(bool ok, const char *what) {
    if (!ok) {
        unsigned long err_code = ERR_get_error();
        if (err_code != 0) {
            char buf[256];
            ERR_error_string_n(err_code, buf, sizeof(buf));
            std::cerr << "openssl: " << what << " " << buf << std::endl;
        }
        std::exit(1);
    }
}

BIGNUM* dh_get_public(const BIGNUM *priv, BN_CTX *ctx) {
    BIGNUM *r = BN_new();
    must_ssl(r, "allocating BN");
    static BIGNUM* p = [] {
        BIGNUM* v = nullptr;
        BN_hex2bn(&v, DH_P_HEX);
        return v;
    }();
    static BIGNUM* g = [] {
        BIGNUM* v = BN_new();
        BN_set_word(v, DH_G);
        return v;
    }();
    must_ssl(BN_mod_exp(r, g, priv, p, ctx), "DH get_public");
    return r;
}

BIGNUM* dh_gen_priv_key(void) {
    BIGNUM *r = BN_new();
    must_ssl(BN_rand(r, DH_PRIV_KEY_BITS, 0, 0), "DH gen_priv_key");
    return r;
}

static BIGNUM* dh_get_shared_secret(const BIGNUM* pub, const BIGNUM* priv,
                             BN_CTX* ctx) {
    static BIGNUM* p = [] {
        BIGNUM* v = nullptr;
        BN_hex2bn(&v, DH_P_HEX);
        return v;
    }();
    static BIGNUM* p_minus_1 = [] {
        BIGNUM* v = BN_dup(p);
        BN_sub_word(v, 1);
        return v;
    }();

    if (BN_cmp(pub, BN_value_one()) <= 0 || BN_cmp(pub, p_minus_1) >= 0)
        return nullptr;

    BIGNUM *r = BN_new();
    if (!BN_mod_exp(r, pub, priv, p, ctx)) {
        BN_free(r);
        return nullptr;
    }
    return r;
}

// using sha256
bool dh_get_shared_key(const BIGNUM* pub, const BIGNUM* priv,
                       std::array<uint8_t, DH_SHARED_KEY_BYTES>& shared_key,
                       BN_CTX* ctx) {
    BIGNUM* shared_secret = dh_get_shared_secret(pub, priv, ctx);
    if (!shared_secret) {
        BN_free(shared_secret);
        return false;
    }

    std::vector<uint8_t> shared_secret_bytes(BN_num_bytes(shared_secret));
    BN_bn2bin(shared_secret, shared_secret_bytes.data());
    BN_free(shared_secret);

    return EVP_Digest(shared_secret_bytes.data(), shared_secret_bytes.size(),
                      shared_key.data(), nullptr, EVP_sha256(), nullptr);
}

bool dh_get_shared_key_fgp(std::array<uint8_t, DH_SHARED_KEY_BYTES>& shared_key,
                           std::array<uint8_t, DH_SHARED_KEY_BYTES>& fgp) {
    return EVP_Digest(shared_key.data(), shared_key.size(), fgp.data(), nullptr,
                      EVP_sha256(), nullptr);
}
