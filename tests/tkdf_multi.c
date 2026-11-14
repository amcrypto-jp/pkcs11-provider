/* SPDX-License-Identifier: Apache-2.0
 * Regression checks for the TLS multi SKEY provider interface.
 * All input secrets and plaintexts here are public test data.
 * Token operations use a mandatory provider property; no implicit fallback.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>

#ifdef OSSL_FUNC_KDF_DERIVE_MULTI

#define CHECK(x) \
    do { \
        if (!(x)) { \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); \
            goto done; \
        } \
    } while (0)
static const char *token_query = "provider=pkcs11";
static unsigned char prefix[] = { 0x74, 0x6c, 0x73, 0x31, 0x33, 0x20 };
static unsigned char traffic_secret[] = {
    0xa1, 0x1a, 0xf9, 0xf0, 0x55, 0x31, 0xf8, 0x56, 0xad, 0x47, 0x11,
    0x6b, 0x45, 0xa9, 0x50, 0x32, 0x82, 0x04, 0xb4, 0xf4, 0x4b, 0xfb,
    0x6b, 0x3a, 0x4b, 0x4f, 0x1f, 0x3f, 0xcb, 0x63, 0x16, 0x43
};
static const unsigned char rfc_key[] = { 0x9f, 0x02, 0x28, 0x3b, 0x6c, 0x9c,
                                         0x07, 0xef, 0xc2, 0x6b, 0xb9, 0xf2,
                                         0xac, 0x92, 0xe3, 0x56 };
static const unsigned char rfc_iv[] = { 0xcf, 0x78, 0x2b, 0x88, 0xdd, 0x83,
                                        0x54, 0x9a, 0xad, 0xf1, 0xe9, 0x84 };
/* RFC 8448 server Finished transcript hash used for application traffic secrets. */
static unsigned char transcript[] = { 0x96, 0x08, 0x10, 0x2a, 0x0f, 0x1c, 0xcc,
                                      0x6d, 0xb6, 0x25, 0x0b, 0x7b, 0x7e, 0x41,
                                      0x7b, 0x1a, 0x00, 0x0e, 0xaa, 0xda, 0x3d,
                                      0xaa, 0xe4, 0x77, 0x7a, 0x76, 0x86, 0xc9,
                                      0xff, 0x83, 0xdf, 0x13 };

static int export_called(const OSSL_PARAM params[], void *arg)
{
    int *called = arg;
    if (OSSL_PARAM_locate_const(params, OSSL_SKEY_PARAM_RAW_BYTES)) ++*called;
    return 1;
}

static int opaque_key(EVP_SKEY *key)
{
    const unsigned char *raw = NULL;
    size_t len = 0;
    int called = 0;
    if (!key || strcmp(EVP_SKEY_get0_provider_name(key), "pkcs11")) return 0;
    if (EVP_SKEY_get0_raw_key(key, &raw, &len)) return 0;
    ERR_clear_error();
    if (EVP_SKEY_export(key, OSSL_SKEYMGMT_SELECT_SECRET_KEY, export_called,
                        &called)
        || called)
        return 0;
    ERR_clear_error();
    return 1;
}

static int cipher_matches(OSSL_LIB_CTX *libctx, EVP_SKEY *key, const char *name,
                          const unsigned char *reference,
                          const unsigned char *iv, size_t ivlen)
{
    EVP_CIPHER *token = NULL, *software = NULL;
    EVP_CIPHER_CTX *a = NULL, *b = NULL;
    unsigned char input[32], outa[64], outb[64], taga[16], tagb[16],
        nonce[16] = { 0 };
    unsigned char aad[] = { 0x17, 0x03, 0x03, 0, 48 };
    size_t i, noncelen;
    int na = 0, nb = 0, fa = 0, fb = 0, ignored, ok = 0;
    int gcm = strstr(name, "GCM") != NULL;
    for (i = 0; i < sizeof(input); i++)
        input[i] = (unsigned char)i;
    if (ivlen) memcpy(nonce, iv, ivlen);
    noncelen = gcm ? 12 : 16;
    if (gcm && ivlen == 4) nonce[11] = 1; /* explicit TLS 1.2 nonce portion */
    CHECK((token = EVP_CIPHER_fetch(libctx, name, token_query)) != NULL);
    CHECK(!strcmp(OSSL_PROVIDER_get0_name(EVP_CIPHER_get0_provider(token)),
                  "pkcs11"));
    CHECK((software = EVP_CIPHER_fetch(libctx, name, "provider=default"))
          != NULL);
    CHECK((a = EVP_CIPHER_CTX_new()) != NULL
          && (b = EVP_CIPHER_CTX_new()) != NULL);
    CHECK(EVP_CipherInit_SKEY(a, token, key, nonce, noncelen, 1, NULL));
    CHECK(EVP_EncryptInit_ex2(b, software, reference, nonce, NULL));
    if (gcm) {
        CHECK(EVP_EncryptUpdate(a, NULL, &ignored, aad, sizeof(aad)));
        CHECK(EVP_EncryptUpdate(b, NULL, &ignored, aad, sizeof(aad)));
    } else {
        CHECK(EVP_CIPHER_CTX_set_padding(a, 0));
        CHECK(EVP_CIPHER_CTX_set_padding(b, 0));
    }
    CHECK(EVP_EncryptUpdate(a, outa, &na, input, sizeof(input)));
    CHECK(EVP_EncryptUpdate(b, outb, &nb, input, sizeof(input)));
    CHECK(EVP_EncryptFinal_ex(a, outa + na, &fa));
    CHECK(EVP_EncryptFinal_ex(b, outb + nb, &fb));
    CHECK(na + fa == nb + fb && !memcmp(outa, outb, na + fa));
    if (gcm) {
        CHECK(
            EVP_CIPHER_CTX_ctrl(a, EVP_CTRL_AEAD_GET_TAG, sizeof(taga), taga));
        CHECK(
            EVP_CIPHER_CTX_ctrl(b, EVP_CTRL_AEAD_GET_TAG, sizeof(tagb), tagb));
        CHECK(!memcmp(taga, tagb, sizeof(taga)));
    }
    ok = 1;
done:
    EVP_CIPHER_CTX_free(a);
    EVP_CIPHER_CTX_free(b);
    EVP_CIPHER_free(token);
    EVP_CIPHER_free(software);
    return ok;
}

/* Consume native MAC keys through EVP, with an independent raw-key reference. */
static int mac_matches(OSSL_LIB_CTX *libctx, EVP_SKEY *key, const char *digest,
                       const unsigned char *reference, size_t keylen)
{
    EVP_MAC *token = NULL, *software = NULL;
    EVP_MAC_CTX *a = NULL, *b = NULL, *copy = NULL;
    unsigned char message[57], actual[64], expected[64], duplicated[64];
    size_t actual_len = 0, expected_len = 0, duplicated_len = 0;
    OSSL_PARAM params[] = { OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                   (char *)digest, 0),
                            OSSL_PARAM_END };
    int ok = 0;
    for (size_t i = 0; i < sizeof(message); i++)
        message[i] = (unsigned char)i;
    CHECK((token = EVP_MAC_fetch(libctx, "HMAC", token_query)) != NULL);
    CHECK(!strcmp(OSSL_PROVIDER_get0_name(EVP_MAC_get0_provider(token)),
                  "pkcs11"));
    CHECK((software = EVP_MAC_fetch(libctx, "HMAC", "provider=default"))
          != NULL);
    CHECK((a = EVP_MAC_CTX_new(token)) != NULL
          && (b = EVP_MAC_CTX_new(software)) != NULL);
    CHECK(EVP_MAC_init_SKEY(a, key, params));
    CHECK(EVP_MAC_init(b, reference, keylen, params));
    CHECK(EVP_MAC_update(a, message, 13));
    CHECK((copy = EVP_MAC_CTX_dup(a)) != NULL);
    CHECK(EVP_MAC_update(a, message + 13, sizeof(message) - 13));
    CHECK(EVP_MAC_update(copy, message + 13, sizeof(message) - 13));
    CHECK(EVP_MAC_update(b, message, sizeof(message)));
    CHECK(EVP_MAC_final(a, actual, &actual_len, sizeof(actual)));
    CHECK(EVP_MAC_final(copy, duplicated, &duplicated_len, sizeof(duplicated)));
    CHECK(EVP_MAC_final(b, expected, &expected_len, sizeof(expected)));
    CHECK(actual_len == expected_len && duplicated_len == expected_len);
    CHECK(!memcmp(actual, expected, actual_len));
    CHECK(!memcmp(duplicated, expected, actual_len));
    CHECK(EVP_MAC_init(a, NULL, 0, NULL));
    CHECK(EVP_MAC_init(b, NULL, 0, NULL));
    CHECK(EVP_MAC_final(a, actual, &actual_len, sizeof(actual)));
    CHECK(EVP_MAC_final(b, expected, &expected_len, sizeof(expected)));
    CHECK(actual_len == expected_len && !memcmp(actual, expected, actual_len));
    ok = 1;
done:
    EVP_MAC_CTX_free(a);
    EVP_MAC_CTX_free(b);
    EVP_MAC_CTX_free(copy);
    EVP_MAC_free(token);
    EVP_MAC_free(software);
    return ok;
}

static int baseline_control(OSSL_LIB_CTX *libctx)
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *ctx = NULL;
    EVP_SKEY *key = NULL;
    OSSL_PARAM p[7];
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY, n = 0, ok = 0;
    unsigned char label[] = { 0x6b, 0x65, 0x79 };
    unsigned char raw[sizeof(rfc_key)];
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                              (char *)"SHA256", 0);
    p[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, traffic_secret, sizeof(traffic_secret));
    p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, prefix,
                                               sizeof(prefix));
    p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, label,
                                               sizeof(label));
    p[n] = OSSL_PARAM_construct_end();
    CHECK((kdf = EVP_KDF_fetch(libctx, "TLS13-KDF", token_query)) != NULL);
    CHECK(
        !strcmp(OSSL_PROVIDER_get0_name(EVP_KDF_get0_provider(kdf)), "pkcs11"));
    CHECK((ctx = EVP_KDF_CTX_new(kdf)) != NULL);
    CHECK(EVP_KDF_derive(ctx, raw, sizeof(raw), p));
    CHECK(!memcmp(raw, rfc_key, sizeof(raw)));
    EVP_KDF_CTX_reset(ctx);
    CHECK((key = EVP_KDF_derive_SKEY(ctx, NULL, "AES", token_query, 16, p))
          != NULL);
    CHECK(!strcmp(EVP_SKEY_get0_provider_name(key), "pkcs11"));
    EVP_KDF_CTX_free(ctx);
    ctx = NULL;
    CHECK(cipher_matches(libctx, key, "AES-128-GCM", rfc_key, rfc_iv,
                         sizeof(rfc_iv)));
    puts("PASS legacy control: raw TLS13 expansion and native SKEY consumed by "
         "pkcs11 AES-GCM "
         "after KDF free; RFC 8448 matches");
    ok = 1;
done:
    EVP_SKEY_free(key);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

static int capability(OSSL_PROVIDER *provider, const char *name)
{
    int no_cache = 0, flags = 0;
    const OSSL_ALGORITHM *algs =
        OSSL_PROVIDER_query_operation(provider, OSSL_OP_KDF, &no_cache);
    const OSSL_ALGORITHM *a;
    if (algs) {
        for (a = algs; a->algorithm_names; a++) {
            const OSSL_DISPATCH *d;
            if (strcmp(a->algorithm_names, name)) continue;
            for (d = a->implementation; d->function_id; d++) {
                if (d->function_id == OSSL_FUNC_KDF_DERIVE_MULTI) flags |= 1;
                if (d->function_id == OSSL_FUNC_KDF_GET_SKEY) flags |= 2;
                if (d->function_id == OSSL_FUNC_KDF_GET_IV) flags |= 4;
            }
        }
        OSSL_PROVIDER_unquery_operation(provider, OSSL_OP_KDF, algs);
    }
    printf("CAPABILITY %s: derive_multi=%d get_skey=%d get_iv=%d\n", name,
           !!(flags & 1), !!(flags & 2), !!(flags & 4));
    return flags == 7;
}

struct test_case {
    const char *name, *digest, *cipher;
    int tls13, data_mode, native_input;
    size_t keylen, maclen, ivlen;
};

/* Create a nonextractable generic input key with the new token API. The
 * reference calculation uses the original raw TLS13 expansion interface.
 */
static EVP_SKEY *native_input(OSSL_LIB_CTX *libctx, const char *digest,
                              unsigned char *secret, size_t len)
{
    EVP_KDF *token = NULL, *software = NULL;
    EVP_KDF_CTX *a = NULL, *b = NULL;
    EVP_SKEY *key = NULL;
    OSSL_PARAM p[8];
    unsigned char label[] = { 0x6b, 0x65, 0x79 };
    size_t ivlen = 0;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY, ok = 0;
    p[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                            (char *)digest, 0);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret, len);
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, prefix,
                                             sizeof(prefix));
    p[4] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, label,
                                             sizeof(label));
    p[5] = OSSL_PARAM_construct_size_t(OSSL_KDF_PARAM_CIPHER_KEY_LEN, &len);
    p[6] = OSSL_PARAM_construct_size_t(OSSL_KDF_PARAM_IV_LEN, &ivlen);
    p[7] = OSSL_PARAM_construct_end();
    CHECK((token = EVP_KDF_fetch(libctx, "TLS13-KDF", token_query)) != NULL);
    CHECK((software = EVP_KDF_fetch(libctx, "TLS13-KDF", "provider=default"))
          != NULL);
    CHECK((a = EVP_KDF_CTX_new(token)) != NULL
          && (b = EVP_KDF_CTX_new(software)) != NULL);
    CHECK(EVP_KDF_derive_SKEYs(a, p));
    CHECK((key = EVP_KDF_CTX_get1_SKEY(a, OSSL_KDF_PURPOSE_CLIENT_KEY,
                                       token_query))
          != NULL);
    CHECK(!strcmp(EVP_SKEY_get0_skeymgmt_name(key), "GENERIC-SECRET"));
    CHECK(opaque_key(key));
    CHECK(EVP_KDF_derive(b, secret, len, p));
    ok = 1;
done:
    EVP_KDF_CTX_free(a);
    EVP_KDF_CTX_free(b);
    EVP_KDF_free(token);
    EVP_KDF_free(software);
    if (!ok) {
        EVP_SKEY_free(key);
        key = NULL;
    }
    return key;
}

static int reference_bytes(OSSL_LIB_CTX *libctx, const struct test_case *tc,
                           unsigned char *secret, size_t secretlen,
                           unsigned char *seed, unsigned char key[2][32],
                           unsigned char iv[2][16], unsigned char mac[2][64])
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *ctx = NULL;
    OSSL_PARAM p[7];
    unsigned char block[224];
    size_t total = 2 * (tc->maclen + tc->keylen + tc->ivlen);
    int n = 0, mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY, ok = 0;
    unsigned char key_label[] = { 0x6b, 0x65, 0x79 },
                  iv_label[] = { 0x69, 0x76 };
    if (tc->tls13 && !tc->native_input && tc->keylen == 16
        && !strcmp(tc->digest, "SHA256")) {
        memcpy(key[0], rfc_key, sizeof(rfc_key));
        memcpy(key[1], rfc_key, sizeof(rfc_key));
        memcpy(iv[0], rfc_iv, sizeof(rfc_iv));
        memcpy(iv[1], rfc_iv, sizeof(rfc_iv));
        return 1;
    }
    CHECK((kdf = EVP_KDF_fetch(libctx, tc->tls13 ? "TLS13-KDF" : "TLS1-PRF",
                               "provider=default"))
          != NULL);
    CHECK((ctx = EVP_KDF_CTX_new(kdf)) != NULL);
    p[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                              (char *)tc->digest, 0);
    p[n++] = OSSL_PARAM_construct_octet_string(
        tc->tls13 ? OSSL_KDF_PARAM_KEY : OSSL_KDF_PARAM_SECRET, secret,
        secretlen);
    if (tc->tls13) {
        p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX,
                                                   prefix, sizeof(prefix));
        p[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_LABEL, key_label, sizeof(key_label));
        p[n] = OSSL_PARAM_construct_end();
        CHECK(EVP_KDF_derive(ctx, key[0], tc->keylen, p));
        p[n - 1] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_LABEL, iv_label, sizeof(iv_label));
        CHECK(EVP_KDF_derive(ctx, iv[0], tc->ivlen, p));
        memcpy(key[1], key[0], tc->keylen);
        memcpy(iv[1], iv[0], tc->ivlen);
    } else {
        p[n++] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, seed, 77);
        p[n] = OSSL_PARAM_construct_end();
        CHECK(EVP_KDF_derive(ctx, block, total, p));
        memcpy(mac[0], block, tc->maclen);
        memcpy(mac[1], block + tc->maclen, tc->maclen);
        memcpy(key[0], block + 2 * tc->maclen, tc->keylen);
        memcpy(key[1], block + 2 * tc->maclen + tc->keylen, tc->keylen);
        memcpy(iv[0], block + 2 * tc->maclen + 2 * tc->keylen, tc->ivlen);
        memcpy(iv[1], block + 2 * tc->maclen + 2 * tc->keylen + tc->ivlen,
               tc->ivlen);
    }
    ok = 1;
done:
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

static int check_case(OSSL_LIB_CTX *libctx, const struct test_case *tc)
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *ctx = NULL;
    EVP_SKEY *keys[2] = { NULL, NULL }, *again = NULL, *input = NULL,
             *mac[2] = { NULL, NULL };
    unsigned char secret[48], seed[77], expected[2][32] = { { 0 } },
                                        iv[2][16] = { { 0 } };
    unsigned char expected_mac[2][64] = { { 0 } };
    const unsigned char *borrowed = NULL;
    size_t borrowed_len = 0, secretlen, keylen = tc->keylen,
           maclen = tc->maclen, ivlen = tc->ivlen;
    const char *purpose[2];
    OSSL_PARAM p[14], data[3], bad[2];
    int n = 0, mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY, ok = 0;
    size_t i;
    printf("CASE %s\n", tc->name);
    for (i = 0; i < sizeof(secret); i++)
        secret[i] = (unsigned char)(i + 1);
    if (tc->tls13 && !strcmp(tc->digest, "SHA256")) {
        memcpy(secret, traffic_secret, sizeof(traffic_secret));
        secretlen = sizeof(traffic_secret);
    } else
        secretlen = sizeof(secret);
    memcpy(seed, "key expansion", 13);
    for (i = 13; i < sizeof(seed); i++)
        seed[i] = (unsigned char)i;
    purpose[0] = tc->tls13 ? OSSL_KDF_PURPOSE_CLIENT_KEY
                           : OSSL_KDF_PURPOSE_CLIENT_CIPHER_KEY;
    purpose[1] = tc->tls13 ? OSSL_KDF_PURPOSE_SERVER_KEY
                           : OSSL_KDF_PURPOSE_SERVER_CIPHER_KEY;
    if (tc->native_input)
        CHECK((input = native_input(libctx, tc->digest, secret, secretlen))
              != NULL);
    CHECK(reference_bytes(libctx, tc, secret, secretlen, seed, expected, iv,
                          expected_mac));
    CHECK((kdf = EVP_KDF_fetch(libctx, tc->tls13 ? "TLS13-KDF" : "TLS1-PRF",
                               token_query))
          != NULL);
    CHECK(
        !strcmp(OSSL_PROVIDER_get0_name(EVP_KDF_get0_provider(kdf)), "pkcs11"));
    {
        const OSSL_PARAM *table = EVP_KDF_gettable_ctx_params(kdf);
        CHECK(table != NULL);
        CHECK(OSSL_PARAM_locate_const(table, purpose[0]) != NULL);
        CHECK(OSSL_PARAM_locate_const(
                  table, tc->tls13 ? OSSL_KDF_PURPOSE_CLIENT_CIPHER_KEY
                                   : OSSL_KDF_PURPOSE_CLIENT_KEY)
              == NULL);
        table = EVP_KDF_settable_ctx_params(kdf);
        CHECK(table != NULL);
        CHECK(OSSL_PARAM_locate_const(table, OSSL_KDF_PARAM_CIPHER_KEY_LEN)
              != NULL);
        CHECK(OSSL_PARAM_locate_const(table, OSSL_KDF_PARAM_IV_LEN) != NULL);
    }
    CHECK((ctx = EVP_KDF_CTX_new(kdf)) != NULL);
    if (tc->native_input) {
        CHECK(EVP_KDF_CTX_set_SKEY(ctx, input,
                                   tc->tls13 ? OSSL_KDF_PARAM_KEY
                                             : OSSL_KDF_PARAM_SECRET));
        EVP_SKEY_free(input);
        input = NULL;
    } else {
        p[n++] = OSSL_PARAM_construct_octet_string(
            tc->tls13 ? OSSL_KDF_PARAM_KEY : OSSL_KDF_PARAM_SECRET, secret,
            secretlen);
    }
    p[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                              (char *)tc->digest, 0);
    p[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER,
                                              (char *)tc->cipher, 0);
    p[n++] =
        OSSL_PARAM_construct_size_t(OSSL_KDF_PARAM_CIPHER_KEY_LEN, &keylen);
    p[n++] = OSSL_PARAM_construct_size_t(OSSL_KDF_PARAM_IV_LEN, &ivlen);
    if (tc->tls13) {
        p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX,
                                                   prefix, sizeof(prefix));
        data[0] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_DATA, transcript, sizeof(transcript));
        data[1] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        data[2] = OSSL_PARAM_construct_end();
        if (tc->data_mode == 1) p[n++] = data[0];
        if (tc->data_mode == 2) CHECK(EVP_KDF_CTX_set_params(ctx, data));
    } else {
        /* Match callers that pass the label and randoms as separate seeds. */
        p[n++] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, seed, 13);
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
                                                   seed + 13, 32);
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
                                                   seed + 45, 32);
        p[n++] =
            OSSL_PARAM_construct_size_t(OSSL_KDF_PARAM_MAC_KEY_LEN, &maclen);
    }
    p[n] = OSSL_PARAM_construct_end();
    CHECK(EVP_KDF_derive_SKEYs(ctx, p));
    {
        size_t size = 0;
        char type[32] = "untouched", mac_type[32] = "untouched";
        OSSL_PARAM query[] = {
            OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, &size),
            OSSL_PARAM_utf8_string(purpose[0], type, sizeof(type)),
            OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_CLIENT_MAC_KEY, mac_type,
                                   sizeof(mac_type)),
            OSSL_PARAM_END
        };
        CHECK(EVP_KDF_CTX_get_params(ctx, query));
        CHECK(size == SIZE_MAX && !strcmp(type, "AES"));
        if (tc->maclen != 0) {
            CHECK(!strcmp(mac_type, "GENERIC-SECRET"));
            CHECK(OSSL_PARAM_modified(&query[2]));
        } else {
            CHECK(!strcmp(mac_type, "untouched"));
            CHECK(!OSSL_PARAM_modified(&query[2]));
            again = EVP_KDF_CTX_get1_SKEY(ctx, OSSL_KDF_PURPOSE_CLIENT_MAC_KEY,
                                          token_query);
            CHECK(again == NULL);
            ERR_clear_error();
        }
    }
    for (i = 0; i < 2; i++) {
        CHECK((keys[i] = EVP_KDF_CTX_get1_SKEY(ctx, purpose[i], token_query))
              != NULL);
        CHECK(opaque_key(keys[i]));
        if (tc->ivlen) {
            CHECK(EVP_KDF_CTX_get0_IV(ctx,
                                      i ? OSSL_KDF_PURPOSE_SERVER_IV
                                        : OSSL_KDF_PURPOSE_CLIENT_IV,
                                      &borrowed, &borrowed_len));
            CHECK(borrowed_len == tc->ivlen
                  && !memcmp(borrowed, iv[i], borrowed_len));
        }
        CHECK(cipher_matches(libctx, keys[i], tc->cipher, expected[i], iv[i],
                             tc->ivlen));
    }
    CHECK((again = EVP_KDF_CTX_get1_SKEY(ctx, purpose[0], token_query))
          != NULL);
    CHECK(opaque_key(again));
    if (!tc->tls13 && tc->maclen) {
        for (i = 0; i < 2; i++) {
            CHECK((mac[i] = EVP_KDF_CTX_get1_SKEY(
                       ctx,
                       i ? OSSL_KDF_PURPOSE_SERVER_MAC_KEY
                         : OSSL_KDF_PURPOSE_CLIENT_MAC_KEY,
                       token_query))
                  != NULL);
            CHECK(opaque_key(mac[i]));
            CHECK(mac_matches(libctx, mac[i], tc->digest, expected_mac[i],
                              tc->maclen));
        }
    }
    if (tc->ivlen) {
        size_t next_ivlen = tc->ivlen == 12 ? 16 : 12;
        OSSL_PARAM next[] = { OSSL_PARAM_size_t(OSSL_KDF_PARAM_IV_LEN,
                                                &next_ivlen),
                              OSSL_PARAM_END };
        CHECK(EVP_KDF_CTX_set_params(ctx, next));
        CHECK(EVP_KDF_CTX_get0_IV(ctx, OSSL_KDF_PURPOSE_CLIENT_IV, &borrowed,
                                  &borrowed_len));
        CHECK(borrowed_len == tc->ivlen
              && !memcmp(borrowed, iv[0], borrowed_len));
        next_ivlen = tc->ivlen;
        CHECK(EVP_KDF_CTX_set_params(ctx, next));
    }
    CHECK(!EVP_KDF_CTX_get0_IV(ctx, purpose[0], &borrowed, &borrowed_len));
    ERR_clear_error();
    CHECK(EVP_KDF_derive_SKEYs(
        ctx, NULL)); /* old handles must survive replacement */
    CHECK(cipher_matches(libctx, again, tc->cipher, expected[0], iv[0],
                         tc->ivlen));
    bad[0] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_CIPHER, (char *)"unsupported-test-cipher", 0);
    bad[1] = OSSL_PARAM_construct_end();
    CHECK(!EVP_KDF_derive_SKEYs(ctx, bad));
    ERR_clear_error();
    {
        EVP_SKEY *missing = EVP_KDF_CTX_get1_SKEY(ctx, purpose[0], token_query);
        if (missing) {
            EVP_SKEY_free(missing);
            CHECK(0);
        }
        ERR_clear_error();
    }
    EVP_KDF_CTX_reset(ctx);
    EVP_KDF_CTX_free(ctx);
    ctx = NULL;
    EVP_SKEY_free(keys[0]);
    keys[0] = NULL;
    CHECK(cipher_matches(libctx, again, tc->cipher, expected[0], iv[0],
                         tc->ivlen));
    CHECK(cipher_matches(libctx, keys[1], tc->cipher, expected[1], iv[1],
                         tc->ivlen));
    if (mac[0]) {
        for (i = 0; i < 2; i++) {
            CHECK(opaque_key(mac[i]));
            CHECK(mac_matches(libctx, mac[i], tc->digest, expected_mac[i],
                              tc->maclen));
        }
        printf("PASS MAC consumption %s: both directions, duplicated contexts, "
               "retained keys\n",
               tc->digest);
    }
    printf("PASS %s: reference output, opaque keys, cipher use, repeated "
           "retrieval, replacement, failure cleanup, context lifetime\n",
           tc->name);
    ok = 1;
done:
    if (!ok) ERR_print_errors_fp(stderr);
    EVP_SKEY_free(keys[0]);
    EVP_SKEY_free(keys[1]);
    EVP_SKEY_free(again);
    EVP_SKEY_free(input);
    EVP_SKEY_free(mac[0]);
    EVP_SKEY_free(mac[1]);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

/* Optional outputs and cipher size inference use the same public RFC fixture. */
static int optional_outputs(OSSL_LIB_CTX *libctx)
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *ctx = NULL;
    EVP_SKEY *key = NULL;
    const unsigned char *iv = NULL;
    size_t ivlen = 12, actual = 0, keylen = 0;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY, ok = 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, traffic_secret,
                                sizeof(traffic_secret)),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PREFIX, prefix, sizeof(prefix)),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_CIPHER_KEY_LEN, &keylen),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_IV_LEN, &ivlen),
        OSSL_PARAM_END
    };
    CHECK((kdf = EVP_KDF_fetch(libctx, "TLS13-KDF", token_query)) != NULL);
    CHECK((ctx = EVP_KDF_CTX_new(kdf)) != NULL);
    CHECK(EVP_KDF_derive_SKEYs(ctx, params));
    CHECK(EVP_KDF_CTX_get0_IV(ctx, OSSL_KDF_PURPOSE_CLIENT_IV, &iv, &actual));
    CHECK(actual == sizeof(rfc_iv) && !memcmp(iv, rfc_iv, actual));
    key = EVP_KDF_CTX_get1_SKEY(ctx, OSSL_KDF_PURPOSE_CLIENT_KEY, token_query);
    CHECK(key == NULL);
    ERR_clear_error();
    EVP_KDF_CTX_reset(ctx);
    params[4] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER,
                                                 (char *)"AES-128-GCM", 0);
    ivlen = 0;
    CHECK(EVP_KDF_derive_SKEYs(ctx, params));
    CHECK((key = EVP_KDF_CTX_get1_SKEY(ctx, OSSL_KDF_PURPOSE_CLIENT_KEY,
                                       token_query))
          != NULL);
    CHECK(opaque_key(key));
    CHECK(!EVP_KDF_CTX_get0_IV(ctx, OSSL_KDF_PURPOSE_CLIENT_IV, &iv, &actual));
    ERR_clear_error();
    EVP_KDF_CTX_free(ctx);
    ctx = NULL;
    CHECK(cipher_matches(libctx, key, "AES-128-GCM", rfc_key, rfc_iv,
                         sizeof(rfc_iv)));
    puts("PASS optional outputs: IV alone; inferred AES key length with no IV");
    ok = 1;
done:
    if (!ok) ERR_print_errors_fp(stderr);
    EVP_SKEY_free(key);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *provider = NULL;
    int ok = 1, has13, has12, result = 1;
    size_t i;
    static const struct test_case cases[] = {
        { "TLS13 RFC8448 empty DATA", "SHA256", "AES-128-GCM", 1, 0, 0, 16, 0,
          12 },
        { "TLS13 RFC8448 supplied DATA", "SHA256", "AES-128-GCM", 1, 1, 0, 16,
          0, 12 },
        { "TLS13 retained DATA native input", "SHA256", "AES-128-GCM", 1, 2, 1,
          16, 0, 12 },
        { "TLS13 SHA384 AES256 native input", "SHA384", "AES-256-GCM", 1, 1, 1,
          32, 0, 12 },
        { "TLS12 SHA256 AES128 GCM", "SHA256", "AES-128-GCM", 0, 0, 0, 16, 0,
          4 },
        { "TLS12 SHA256 AES128 CBC MAC keys", "SHA256", "AES-128-CBC", 0, 0, 0,
          16, 32, 0 },
        { "TLS12 SHA384 AES256 GCM native input", "SHA384", "AES-256-GCM", 0, 0,
          1, 32, 0, 4 },
        { "TLS12 SHA384 AES256 CBC MAC keys", "SHA384", "AES-256-CBC", 0, 0, 1,
          32, 48, 0 }
    };
    if (argc != 3) {
        fprintf(stderr, "usage: %s openssl.cnf baseline|multi\n", argv[0]);
        return 1;
    }
    CHECK((libctx = OSSL_LIB_CTX_new()) != NULL);
    CHECK(OSSL_LIB_CTX_load_config(libctx, argv[1]));
    CHECK((provider = OSSL_PROVIDER_load(libctx, "pkcs11")) != NULL);
    printf("OPENSSL %s\n", OpenSSL_version(OPENSSL_VERSION));
    if (!strcmp(argv[2], "baseline")) CHECK(baseline_control(libctx));
    has13 = capability(provider, "TLS13-KDF");
    has12 = capability(provider, "TLS1-PRF");
    if (!has13 || !has12) {
        puts("SKIP: the loaded provider lacks the required multi callbacks; "
             "the test needs TLS1-PRF and TLS13-KDF multi derivation");
        result = 77;
        goto done;
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        ok = check_case(libctx, &cases[i]) && ok;
    ok = optional_outputs(libctx) && ok;
    result = ok ? 0 : 1;
done:
    if (result == 1) ERR_print_errors_fp(stderr);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(libctx);
    return result;
}

#else
int main(void)
{
    puts("SKIP: this OpenSSL build has no KDF multi SKEY interface");
    return 77;
}
#endif
