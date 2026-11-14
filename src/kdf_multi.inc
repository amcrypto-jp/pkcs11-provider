/* SPDX-License-Identifier: Apache-2.0 */

/* Included by kdf.c to share the existing PKCS#11 KDF helpers. */
typedef struct {
    P11PROV_KDF_CTX *inner;
    bool tls13;
    P11PROV_OBJ *keys[4];
    unsigned char iv[2][16];
    unsigned char seed[77];
    size_t seedlen;
    size_t cipher_len;
    size_t key_len;
    size_t mac_len;
    size_t iv_len;
    size_t result_iv_len;
    bool key_len_set;
    bool ready;
} P11PROV_MULTI_KDF_CTX;

static int p11prov_multi_error(P11PROV_MULTI_KDF_CTX *ctx, CK_RV rv,
                               const char *message)
{
    P11PROV_raise(ctx->inner->provctx, rv, "%s", message);
    return RET_OSSL_ERR;
}

static void p11prov_multi_clear(P11PROV_MULTI_KDF_CTX *ctx)
{
    size_t i;
    for (i = 0; i < 4; i++) {
        p11prov_obj_free(ctx->keys[i]);
        ctx->keys[i] = NULL;
    }
    OPENSSL_cleanse(ctx->iv, sizeof(ctx->iv));
    ctx->result_iv_len = 0;
    ctx->ready = false;
}

static void *p11prov_multi_newctx(void *provctx, bool tls13)
{
    P11PROV_MULTI_KDF_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL) return NULL;
    ctx->inner = p11prov_hkdf_newctx(provctx);
    if (ctx->inner == NULL) {
        OPENSSL_free(ctx);
        return NULL;
    }
    ctx->tls13 = tls13;
    ctx->inner->is_tls13_kdf = tls13;
    return ctx;
}

static void *p11prov_multi_tls13_newctx(void *provctx)
{
    return p11prov_multi_newctx(provctx, true);
}

static void *p11prov_multi_tls12_newctx(void *provctx)
{
    return p11prov_multi_newctx(provctx, false);
}

static void p11prov_multi_reset(void *vctx)
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    P11PROV_KDF_CTX *inner = ctx->inner;
    bool tls13 = ctx->tls13;
    p11prov_multi_clear(ctx);
    p11prov_hkdf_reset(inner);
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    ctx->inner = inner;
    ctx->tls13 = tls13;
    inner->is_tls13_kdf = tls13;
}

static void p11prov_multi_freectx(void *vctx)
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    if (ctx != NULL) {
        p11prov_multi_clear(ctx);
        p11prov_hkdf_freectx(ctx->inner);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static int p11prov_multi_set_skey(void *vctx, void *key, const char *name)
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    const char *expected =
        ctx->tls13 ? OSSL_KDF_PARAM_KEY : OSSL_KDF_PARAM_SECRET;
    if (name != NULL && strcmp(name, expected) != 0) return RET_OSSL_OK;
    /* A replacement key may belong to another token slot. */
    if (ctx->inner->session != NULL) {
        p11prov_return_session(ctx->inner->session);
        ctx->inner->session = NULL;
    }
    return p11prov_hkdf_set_skey(ctx->inner, key, OSSL_KDF_PARAM_KEY);
}

static size_t p11prov_multi_cipher_size(const char *cipher)
{
    static const struct {
        const char *name;
        size_t length;
    } names[] = {
        { "AES-128-GCM", 16 }, { "AES-192-GCM", 24 }, { "AES-256-GCM", 32 },
        { "AES-128-CBC", 16 }, { "AES-192-CBC", 24 }, { "AES-256-CBC", 32 },
    };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (OPENSSL_strcasecmp(cipher, names[i].name) == 0)
            return names[i].length;
    return 0;
}

static bool p11prov_multi_hmac_name(const char *name)
{
    static const char *names[] = { "HMAC",          "HMAC-SHA1",
                                   "HMAC-SHA256",   "HMAC-SHA384",
                                   "HMAC-SHA2-256", "HMAC-SHA2-384" };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (OPENSSL_strcasecmp(name, names[i]) == 0) return true;
    return false;
}

static int p11prov_multi_tls12_params(P11PROV_MULTI_KDF_CTX *ctx,
                                      const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;
    const char *digest = NULL;
    CK_RV rv;
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DIGEST);
    if (p != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &digest))
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Invalid digest parameter");
        rv = p11prov_digest_get_by_name(digest, &ctx->inner->hash_mech);
        if (rv != CKR_OK)
            return p11prov_multi_error(ctx, rv, "Unsupported PRF digest");
    }
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SECRET);
    if (p != NULL) {
        const void *secret = NULL;
        size_t length = 0;
        P11PROV_OBJ *newkey = NULL;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &secret, &length)
            || length != 48)
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "TLS 1.2 needs a 48 byte master secret");
        if (ctx->inner->session != NULL) {
            p11prov_return_session(ctx->inner->session);
            ctx->inner->session = NULL;
        }
        rv = inner_pkcs11_key(ctx->inner, CKM_TLS12_KEY_AND_MAC_DERIVE, secret,
                              length, &newkey);
        if (rv != CKR_OK) return RET_OSSL_ERR;
        p11prov_obj_free(ctx->inner->key);
        ctx->inner->key = newkey;
    }
    for (p = params; p->key != NULL; p++) {
        const void *seed = NULL;
        size_t length = 0;
        if (strcmp(p->key, OSSL_KDF_PARAM_SEED) != 0) continue;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &seed, &length)
            || length > sizeof(ctx->seed) - ctx->seedlen)
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Invalid TLS key expansion seed");
        if (length != 0) memcpy(ctx->seed + ctx->seedlen, seed, length);
        ctx->seedlen += length;
    }
    return RET_OSSL_OK;
}

static int p11prov_multi_set_params(void *vctx, const OSSL_PARAM params[])
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    const OSSL_PARAM *p;
    const char *name = NULL;
    size_t length;
    if (params == NULL) return RET_OSSL_OK;
    if (ctx->tls13) {
        if (!p11prov_hkdf_set_ctx_params(ctx->inner, params))
            return RET_OSSL_ERR;
    } else if (!p11prov_multi_tls12_params(ctx, params)) {
        return RET_OSSL_ERR;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_CIPHER);
    if (p != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name)
            || (length = p11prov_multi_cipher_size(name)) == 0)
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Unsupported TLS cipher");
        ctx->cipher_len = length;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_CIPHER_KEY_LEN);
    if (p != NULL) {
        if (!OSSL_PARAM_get_size_t(p, &length) || length > 64)
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Invalid cipher key length");
        ctx->key_len = length;
        ctx->key_len_set = true;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_MAC_KEY_LEN);
    if (p != NULL) {
        if (!OSSL_PARAM_get_size_t(p, &length) || length > 64)
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Invalid MAC key length");
        ctx->mac_len = length;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_IV_LEN);
    if (p != NULL) {
        if (!OSSL_PARAM_get_size_t(p, &length) || length > sizeof(ctx->iv[0]))
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Invalid IV length");
        ctx->iv_len = length;
    }
    if (!ctx->tls13) {
        p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_MAC);
        if (p != NULL
            && (!OSSL_PARAM_get_utf8_string_ptr(p, &name)
                || !p11prov_multi_hmac_name(name)))
            return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                       "Only HMAC key material is supported");
    }
    return RET_OSSL_OK;
}

/* Consume a fresh token handle on both success and failure. */
static int p11prov_multi_capture(P11PROV_MULTI_KDF_CTX *ctx,
                                 CK_OBJECT_HANDLE handle, size_t index)
{
    CK_BBOOL sensitive = CK_FALSE, extractable = CK_TRUE;
    CK_ATTRIBUTE attrs[] = { { CKA_SENSITIVE, &sensitive, sizeof(sensitive) },
                             { CKA_EXTRACTABLE, &extractable,
                               sizeof(extractable) } };
    CK_SESSION_HANDLE session = p11prov_session_handle(ctx->inner->session);
    CK_RV rv = p11prov_GetAttributeValue(ctx->inner->provctx, session, handle,
                                         attrs, 2);
    if (rv == CKR_OK && sensitive == CK_TRUE && extractable == CK_FALSE)
        rv = p11prov_obj_from_handle(ctx->inner->provctx, ctx->inner->session,
                                     handle, &ctx->keys[index]);
    else if (rv == CKR_OK)
        rv = CKR_TEMPLATE_INCONSISTENT;
    if (rv != CKR_OK) {
        p11prov_DestroyObject(ctx->inner->provctx, session, handle);
        return p11prov_multi_error(ctx, rv,
                                   "Failed to obtain an opaque token key");
    }
    return RET_OSSL_OK;
}

static int p11prov_multi_tls13_derive(P11PROV_MULTI_KDF_CTX *ctx, size_t keylen)
{
    unsigned char prefix[] = { 0x74, 0x6c, 0x73, 0x31, 0x33, 0x20 };
    unsigned char key_label[] = { 0x6b, 0x65, 0x79 };
    unsigned char iv_label[] = { 0x69, 0x76 };
    unsigned char *prefix_ptr =
        ctx->inner->prefix ? ctx->inner->prefix : prefix;
    size_t prefix_len =
        ctx->inner->prefix ? ctx->inner->prefixlen : sizeof(prefix);
    CK_KEY_TYPE keytype = ctx->cipher_len ? CKK_AES : CKK_GENERIC_SECRET;
    CK_OBJECT_HANDLE handle;
    CK_RV rv;
    if (ctx->inner->mode != EVP_KDF_HKDF_MODE_EXPAND_ONLY || ctx->mac_len != 0)
        return p11prov_multi_error(
            ctx, CKR_ARGUMENTS_BAD,
            "TLS 1.3 key material requires expansion without MAC keys");
    if (keylen != 0) {
        rv = p11prov_tls13_expand_label_ex(
            ctx->inner, ctx->inner->key, prefix_ptr, prefix_len, key_label,
            sizeof(key_label), NULL, 0, keylen, CKM_HKDF_DERIVE, keytype,
            &handle, true);
        if (rv != CKR_OK)
            return p11prov_multi_error(ctx, rv,
                                       "TLS 1.3 key derivation failed");
        if (!p11prov_multi_capture(ctx, handle, 2)) return RET_OSSL_ERR;
        ctx->keys[3] = p11prov_obj_ref_no_cache(ctx->keys[2]);
        if (ctx->keys[3] == NULL) return RET_OSSL_ERR;
    }
    if (ctx->iv_len != 0) {
        rv = p11prov_tls13_expand_label_ex(
            ctx->inner, ctx->inner->key, prefix_ptr, prefix_len, iv_label,
            sizeof(iv_label), NULL, 0, ctx->iv_len, CKM_HKDF_DATA,
            CKK_GENERIC_SECRET, &handle, false);
        if (rv != CKR_OK)
            return p11prov_multi_error(ctx, rv, "TLS 1.3 IV derivation failed");
        rv = inner_extract_key_value(ctx->inner->provctx, ctx->inner->session,
                                     handle, ctx->iv[0], ctx->iv_len);
        p11prov_DestroyObject(ctx->inner->provctx,
                              p11prov_session_handle(ctx->inner->session),
                              handle);
        if (rv != CKR_OK) return RET_OSSL_ERR;
        memcpy(ctx->iv[1], ctx->iv[0], ctx->iv_len);
    }
    return RET_OSSL_OK;
}

static int p11prov_multi_tls12_derive(P11PROV_MULTI_KDF_CTX *ctx, size_t keylen)
{
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_KEY_TYPE keytype = ctx->cipher_len ? CKK_AES : CKK_GENERIC_SECRET;
    CK_ULONG keysize = keylen;
    CK_SSL3_KEY_MAT_OUT out = { 0 };
    CK_TLS12_KEY_MAT_PARAMS args = { 0 };
    CK_MECHANISM mech = { CKM_TLS12_KEY_AND_MAC_DERIVE, &args, sizeof(args) };
    CK_ATTRIBUTE attrs[] = { { CKA_KEY_TYPE, &keytype, sizeof(keytype) },
                             { CKA_VALUE_LEN, &keysize, sizeof(keysize) },
                             { CKA_TOKEN, &no, sizeof(no) },
                             { CKA_SENSITIVE, &yes, sizeof(yes) },
                             { CKA_EXTRACTABLE, &no, sizeof(no) } };
    CK_OBJECT_HANDLE ignored = CK_INVALID_HANDLE, handles[4];
    CK_RV rv;
    size_t i;
    if (p11prov_obj_get_key_size(ctx->inner->key) != 48
        || ctx->seedlen != sizeof(ctx->seed)
        || memcmp(ctx->seed, "key expansion", 13) != 0)
        return p11prov_multi_error(ctx, CKR_ARGUMENTS_BAD,
                                   "Invalid TLS 1.2 key expansion inputs");
    if (keylen == 0 && ctx->iv_len != 0)
        return p11prov_multi_error(
            ctx, CKR_ARGUMENTS_BAD,
            "TLS 1.2 token IV derivation requires cipher keys");
    out.pIVClient = ctx->iv[0];
    out.pIVServer = ctx->iv[1];
    args.ulMacSizeInBits = ctx->mac_len * 8;
    args.ulKeySizeInBits = keylen * 8;
    args.ulIVSizeInBits = ctx->iv_len * 8;
    args.RandomInfo.pServerRandom = ctx->seed + 13;
    args.RandomInfo.ulServerRandomLen = 32;
    args.RandomInfo.pClientRandom = ctx->seed + 45;
    args.RandomInfo.ulClientRandomLen = 32;
    args.pReturnedKeyMaterial = &out;
    args.prfHashMechanism = ctx->inner->hash_mech;
    rv = p11prov_derive_key(ctx->inner->key, &mech, attrs,
                            sizeof(attrs) / sizeof(attrs[0]),
                            &ctx->inner->session, &ignored);
    if (rv != CKR_OK)
        return p11prov_multi_error(ctx, rv,
                                   "TLS 1.2 key material derivation failed");
    handles[0] = out.hClientMacSecret;
    handles[1] = out.hServerMacSecret;
    handles[2] = out.hClientKey;
    handles[3] = out.hServerKey;
    for (i = 0; i < 4; i++) {
        if (i < 2 ? ctx->mac_len == 0 : keylen == 0) continue;
        if (!p11prov_multi_capture(ctx, handles[i], i)) {
            size_t j;
            for (j = i + 1; j < 4; j++)
                if (handles[j] != CK_INVALID_HANDLE)
                    p11prov_DestroyObject(
                        ctx->inner->provctx,
                        p11prov_session_handle(ctx->inner->session),
                        handles[j]);
            return RET_OSSL_ERR;
        }
    }
    return RET_OSSL_OK;
}

static int p11prov_multi_derive_multi(void *vctx, const OSSL_PARAM params[])
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    size_t keylen;
    p11prov_multi_clear(ctx);
    if (!p11prov_multi_set_params(ctx, params)) return RET_OSSL_ERR;
    keylen = ctx->key_len_set ? ctx->key_len : ctx->cipher_len;
    if (ctx->inner->key == NULL
        || (ctx->inner->hash_mech != CKM_SHA256
            && ctx->inner->hash_mech != CKM_SHA384)
        || (ctx->cipher_len != 0 && keylen != ctx->cipher_len)
        || (keylen == 0 && ctx->mac_len == 0 && ctx->iv_len == 0))
        return p11prov_multi_error(
            ctx, CKR_ARGUMENTS_BAD,
            "Incomplete or inconsistent TLS derivation request");
    if (!(ctx->tls13 ? p11prov_multi_tls13_derive(ctx, keylen)
                     : p11prov_multi_tls12_derive(ctx, keylen))) {
        p11prov_multi_clear(ctx);
        return RET_OSSL_ERR;
    }
    ctx->result_iv_len = ctx->iv_len;
    ctx->ready = true;
    return RET_OSSL_OK;
}

static int p11prov_multi_key_index(P11PROV_MULTI_KDF_CTX *ctx,
                                   const char *purpose)
{
    if (purpose == NULL) return -1;
    if (ctx->tls13) {
        if (strcmp(purpose, OSSL_KDF_PURPOSE_CLIENT_KEY) == 0) return 2;
        if (strcmp(purpose, OSSL_KDF_PURPOSE_SERVER_KEY) == 0) return 3;
    } else {
        if (strcmp(purpose, OSSL_KDF_PURPOSE_CLIENT_MAC_KEY) == 0) return 0;
        if (strcmp(purpose, OSSL_KDF_PURPOSE_SERVER_MAC_KEY) == 0) return 1;
        if (strcmp(purpose, OSSL_KDF_PURPOSE_CLIENT_CIPHER_KEY) == 0) return 2;
        if (strcmp(purpose, OSSL_KDF_PURPOSE_SERVER_CIPHER_KEY) == 0) return 3;
    }
    return -1;
}

static void *p11prov_multi_get_skey(void *vctx, const char *purpose,
                                    void *provctx,
                                    OSSL_FUNC_skeymgmt_import_fn *import)
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    int i = p11prov_multi_key_index(ctx, purpose);
    if (!ctx->ready || i < 0 || ctx->keys[i] == NULL
        || provctx != ctx->inner->provctx)
        return NULL;
    return p11prov_obj_ref_no_cache(ctx->keys[i]);
}

static int p11prov_multi_get_iv(void *vctx, const char *purpose,
                                const unsigned char **iv, size_t *len)
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    int i;
    if (!ctx->ready || ctx->result_iv_len == 0 || purpose == NULL || iv == NULL
        || len == NULL)
        return RET_OSSL_ERR;
    if (strcmp(purpose, OSSL_KDF_PURPOSE_CLIENT_IV) == 0)
        i = 0;
    else if (strcmp(purpose, OSSL_KDF_PURPOSE_SERVER_IV) == 0)
        i = 1;
    else
        return RET_OSSL_ERR;
    *iv = ctx->iv[i];
    *len = ctx->result_iv_len;
    return RET_OSSL_OK;
}

static int p11prov_multi_get_params(void *vctx, OSSL_PARAM params[])
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    OSSL_PARAM *p;
    if (!p11prov_hkdf_get_ctx_params(ctx->inner, params)) return RET_OSSL_ERR;
    for (p = params; p != NULL && p->key != NULL; p++) {
        int i = p11prov_multi_key_index(ctx, p->key);
        if (i >= 0 && ctx->ready && ctx->keys[i] != NULL) {
            const char *type = p11prov_obj_get_key_type(ctx->keys[i]) == CKK_AES
                                   ? "AES"
                                   : "GENERIC-SECRET";
            if (!OSSL_PARAM_set_utf8_string(p, type)) return RET_OSSL_ERR;
        }
    }
    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_multi_gettable_params(bool is_tls13)
{
    static const OSSL_PARAM tls13[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_CLIENT_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_SERVER_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    static const OSSL_PARAM tls12[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_CLIENT_MAC_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_SERVER_MAC_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_CLIENT_CIPHER_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PURPOSE_SERVER_CIPHER_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    return is_tls13 ? tls13 : tls12;
}

static const OSSL_PARAM *p11prov_multi_tls13_gettable_params(void *ctx,
                                                             void *provctx)
{
    return p11prov_multi_gettable_params(true);
}

static const OSSL_PARAM *p11prov_multi_tls12_gettable_params(void *ctx,
                                                             void *provctx)
{
    return p11prov_multi_gettable_params(false);
}

static const OSSL_PARAM *p11prov_multi_tls13_settable_params(void *ctx,
                                                             void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),
        OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PREFIX, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_LABEL, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_DATA, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_CIPHER, NULL, 0),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_CIPHER_KEY_LEN, NULL),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_IV_LEN, NULL),
        OSSL_PARAM_END
    };
    return params;
}

static const OSSL_PARAM *p11prov_multi_tls12_settable_params(void *ctx,
                                                             void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SECRET, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SEED, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_CIPHER, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MAC, NULL, 0),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_CIPHER_KEY_LEN, NULL),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_MAC_KEY_LEN, NULL),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_IV_LEN, NULL),
        OSSL_PARAM_END
    };
    return params;
}

/* Keep the existing TLS13 raw and single SKEY interfaces. TLS1-PRF
 * delegates raw handshake operations to the default provider; its multi
 * derivation uses native PKCS#11 objects.
 */
static int p11prov_multi_derive(void *vctx, unsigned char *key, size_t keylen,
                                const OSSL_PARAM params[])
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    p11prov_multi_clear(ctx);
    if (!ctx->tls13) {
        /* TLS uses the same PRF for raw handshake secrets and native
         * record keys. Delegate only the raw operation; derive_multi
         * always uses the token. */
        EVP_KDF *method = NULL;
        EVP_KDF_CTX *rawctx = NULL;
        OSSL_PARAM *rawparams = NULL;
        size_t count = 0, used = 0;
        int result = RET_OSSL_ERR;
        if (params == NULL) return RET_OSSL_ERR;
        while (params[count].key != NULL)
            count++;
        rawparams = OPENSSL_malloc((count + 2) * sizeof(*rawparams));
        if (rawparams == NULL) return RET_OSSL_ERR;
        for (size_t i = 0; i < count; i++)
            if (strcmp(params[i].key, OSSL_KDF_PARAM_PROPERTIES) != 0)
                rawparams[used++] = params[i];
        rawparams[used++] = OSSL_PARAM_construct_utf8_string(
            OSSL_KDF_PARAM_PROPERTIES, (char *)"provider=default", 0);
        rawparams[used] = OSSL_PARAM_construct_end();
        method = EVP_KDF_fetch(p11prov_ctx_get_libctx(ctx->inner->provctx),
                               "TLS1-PRF", "provider=default");
        if (method != NULL && (rawctx = EVP_KDF_CTX_new(method)) != NULL)
            result = EVP_KDF_derive(rawctx, key, keylen, rawparams);
        EVP_KDF_CTX_free(rawctx);
        EVP_KDF_free(method);
        OPENSSL_free(rawparams);
        return result;
    }
    if (!p11prov_multi_set_params(ctx, params)) return RET_OSSL_ERR;
    return p11prov_tls13_kdf_derive(ctx->inner, key, keylen, NULL);
}

static void *p11prov_multi_derive_skey(void *vctx, const char *type,
                                       void *provctx,
                                       OSSL_FUNC_skeymgmt_import_fn *import,
                                       size_t keylen, const OSSL_PARAM params[])
{
    P11PROV_MULTI_KDF_CTX *ctx = vctx;
    p11prov_multi_clear(ctx);
    if (!p11prov_multi_set_params(ctx, params)) return NULL;
    return p11prov_tls13_kdf_derive_skey(ctx->inner, type, provctx, import,
                                         keylen, NULL);
}

#define DISPATCH_MULTI_ELEM(NAME, name) \
    { OSSL_FUNC_KDF_##NAME, (void (*)(void))p11prov_multi_##name }
#define DISPATCH_MULTI_COMMON \
    DISPATCH_MULTI_ELEM(FREECTX, freectx), DISPATCH_MULTI_ELEM(RESET, reset), \
        DISPATCH_MULTI_ELEM(DERIVE, derive), \
        DISPATCH_MULTI_ELEM(SET_CTX_PARAMS, set_params), \
        DISPATCH_MULTI_ELEM(GET_CTX_PARAMS, get_params), \
        DISPATCH_MULTI_ELEM(SET_SKEY, set_skey), \
        DISPATCH_MULTI_ELEM(DERIVE_MULTI, derive_multi), \
        DISPATCH_MULTI_ELEM(GET_SKEY, get_skey), \
        DISPATCH_MULTI_ELEM(GET_IV, get_iv)

static const OSSL_DISPATCH p11prov_multi_tls13_functions[] = {
    DISPATCH_MULTI_ELEM(NEWCTX, tls13_newctx),
    DISPATCH_MULTI_ELEM(GETTABLE_CTX_PARAMS, tls13_gettable_params),
    DISPATCH_MULTI_ELEM(SETTABLE_CTX_PARAMS, tls13_settable_params),
    DISPATCH_MULTI_ELEM(DERIVE_SKEY, derive_skey),
    DISPATCH_MULTI_COMMON,
    { 0, NULL }
};

static const OSSL_DISPATCH p11prov_multi_tls12_functions[] = {
    DISPATCH_MULTI_ELEM(NEWCTX, tls12_newctx),
    DISPATCH_MULTI_ELEM(GETTABLE_CTX_PARAMS, tls12_gettable_params),
    DISPATCH_MULTI_ELEM(SETTABLE_CTX_PARAMS, tls12_settable_params),
    DISPATCH_MULTI_COMMON,
    { 0, NULL }
};
