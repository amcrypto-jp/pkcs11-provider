/* SPDX-License-Identifier: Apache-2.0 */
#include "provider.h"
#include <string.h>

#if defined(OSSL_FUNC_MAC_INIT_SKEY)

/* Buffer message data so context duplication does not require token
 * operation-state export. Native key objects remain on the token. */
#define P11PROV_MAC_MAX_INPUT (1024 * 1024)
typedef struct {
    P11PROV_CTX *provctx;
    P11PROV_OBJ *key;
    CK_MECHANISM_TYPE mechanism;
    size_t size, blocksize;
    unsigned char *message;
    size_t length;
    bool active;
} P11PROV_MAC_CTX;

static void *p11prov_mac_newctx(void *provctx)
{
    P11PROV_MAC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) ctx->provctx = provctx;
    return ctx;
}

static void p11prov_mac_freectx(void *vctx)
{
    P11PROV_MAC_CTX *ctx = vctx;
    if (ctx == NULL) return;
    p11prov_obj_free(ctx->key);
    OPENSSL_clear_free(ctx->message, ctx->length);
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *p11prov_mac_dupctx(void *vctx)
{
    P11PROV_MAC_CTX *src = vctx, *dst = OPENSSL_memdup(src, sizeof(*src));
    if (dst == NULL) return NULL;
    dst->key = NULL;
    dst->message = NULL;
    if (src->key != NULL
        && (dst->key = p11prov_obj_ref_no_cache(src->key)) == NULL)
        goto err;
    if (src->length != 0
        && (dst->message = OPENSSL_memdup(src->message, src->length)) == NULL)
        goto err;
    return dst;
err:
    p11prov_mac_freectx(dst);
    return NULL;
}

static int p11prov_mac_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *ctx = vctx;
    const OSSL_PARAM *p;
    const char *name = NULL;
    CK_MECHANISM_TYPE digest;
    if (params == NULL) return RET_OSSL_OK;
    if (OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_TLS_DATA_SIZE) != NULL) {
        P11PROV_raise(
            ctx->provctx, CKR_FUNCTION_NOT_SUPPORTED,
            "This HMAC implementation requires encrypt then MAC for TLS CBC");
        return RET_OSSL_ERR;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_DIGEST);
    if (p == NULL) return RET_OSSL_OK;
    if (!OSSL_PARAM_get_utf8_string_ptr(p, &name)
        || p11prov_digest_get_by_name(name, &digest) != CKR_OK)
        return RET_OSSL_ERR;
    switch (digest) {
    case CKM_SHA_1:
        ctx->mechanism = CKM_SHA_1_HMAC;
        break;
    case CKM_SHA256:
        ctx->mechanism = CKM_SHA256_HMAC;
        break;
    case CKM_SHA384:
        ctx->mechanism = CKM_SHA384_HMAC;
        break;
    default:
        return RET_OSSL_ERR;
    }
    return p11prov_digest_get_digest_size(digest, &ctx->size) == CKR_OK
           && p11prov_digest_get_block_size(digest, &ctx->blocksize) == CKR_OK;
}

static int p11prov_mac_init_key(void *vctx, void *key,
                                const OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *ctx = vctx;
    P11PROV_OBJ *newkey;
    ctx->active = false;
    if (key == NULL || p11prov_obj_get_prov_ctx(key) != ctx->provctx
        || !p11prov_mac_set_ctx_params(ctx, params) || ctx->size == 0)
        return RET_OSSL_ERR;
    newkey = p11prov_obj_ref_no_cache(key);
    if (newkey == NULL) return RET_OSSL_ERR;
    p11prov_obj_free(ctx->key);
    ctx->key = newkey;
    OPENSSL_clear_free(ctx->message, ctx->length);
    ctx->message = NULL;
    ctx->length = 0;
    ctx->active = true;
    return RET_OSSL_OK;
}

static int p11prov_mac_init_skey(void *vctx, void *key,
                                 const OSSL_PARAM params[])
{
    return p11prov_mac_init_key(vctx, key, params);
}

static int p11prov_mac_init(void *vctx, const unsigned char *key, size_t keylen,
                            const OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *ctx = vctx;
    if (key != NULL) {
        /* The normal handshake also supplies raw HMAC inputs. Import these
         * separately; derived record keys continue through init_skey. */
        P11PROV_SESSION *session = NULL;
        P11PROV_OBJ *imported = NULL;
        CK_SLOT_ID slot = CK_UNAVAILABLE_INFORMATION;
        CK_RV rv;
        int result = RET_OSSL_ERR;
        if (!p11prov_mac_set_ctx_params(ctx, params) || ctx->size == 0)
            return RET_OSSL_ERR;
        rv = p11prov_get_session(ctx->provctx, &slot, NULL, NULL,
                                 ctx->mechanism, NULL, NULL, LOGIN_NOT_REQUIRED,
                                 false, &session);
        if (rv == CKR_OK)
            rv = p11prov_create_secret_key(ctx->provctx, session, CKF_SIGN,
                                           true, (unsigned char *)key, keylen,
                                           &imported);
        if (rv == CKR_OK) result = p11prov_mac_init_key(ctx, imported, params);
        p11prov_obj_free(imported);
        if (session != NULL) p11prov_return_session(session);
        return result;
    }
    if (keylen != 0 || ctx->key == NULL) return RET_OSSL_ERR;
    return p11prov_mac_init_key(ctx, ctx->key, params);
}

static int p11prov_mac_update(void *vctx, const unsigned char *data,
                              size_t length)
{
    P11PROV_MAC_CTX *ctx = vctx;
    unsigned char *message;
    if (!ctx->active || length > P11PROV_MAC_MAX_INPUT - ctx->length)
        return RET_OSSL_ERR;
    if (length == 0) return RET_OSSL_OK;
    if (data == NULL) return RET_OSSL_ERR;
    message = OPENSSL_realloc(ctx->message, ctx->length + length);
    if (message == NULL) return RET_OSSL_ERR;
    memcpy(message + ctx->length, data, length);
    ctx->message = message;
    ctx->length += length;
    return RET_OSSL_OK;
}

static int p11prov_mac_final(void *vctx, unsigned char *out, size_t *outlen,
                             size_t outsize)
{
    P11PROV_MAC_CTX *ctx = vctx;
    P11PROV_SESSION *session = NULL;
    CK_MECHANISM mech = { ctx->mechanism, NULL, 0 };
    CK_ULONG length = outsize;
    CK_OBJECT_HANDLE key;
    CK_RV rv;
    unsigned char empty = 0;
    if (!ctx->active || outlen == NULL || outsize < ctx->size)
        return RET_OSSL_ERR;
    if (out == NULL) {
        *outlen = ctx->size;
        return RET_OSSL_OK;
    }
    key = p11prov_obj_get_handle(ctx->key);
    if (key == CK_INVALID_HANDLE) return RET_OSSL_ERR;
    rv = p11prov_try_session_ref(ctx->key, mech.mechanism, LOGIN_NOT_REQUIRED,
                                 false, &session);
    if (rv != CKR_OK) goto done;
    rv = p11prov_SignInit(ctx->provctx, p11prov_session_handle(session), &mech,
                          key);
    if (rv != CKR_OK) goto done;
    rv = p11prov_Sign(ctx->provctx, p11prov_session_handle(session),
                      ctx->length ? ctx->message : &empty, ctx->length, out,
                      &length);
    if (rv == CKR_OK && length != ctx->size) rv = CKR_GENERAL_ERROR;
done:
    if (session != NULL) {
        if (rv != CKR_OK) p11prov_session_mark_broken(session);
        p11prov_return_session(session);
    }
    ctx->active = false;
    if (rv != CKR_OK) {
        P11PROV_raise(ctx->provctx, rv, "Token HMAC failed");
        return RET_OSSL_ERR;
    }
    *outlen = length;
    return RET_OSSL_OK;
}

static int p11prov_mac_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *ctx = vctx;
    OSSL_PARAM *p;
    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->size)) return RET_OSSL_ERR;
    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->blocksize))
        return RET_OSSL_ERR;
    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_mac_gettable_ctx_params(void *ctx,
                                                         void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL), OSSL_PARAM_END
    };
    return params;
}

static const OSSL_PARAM *p11prov_mac_settable_ctx_params(void *ctx,
                                                         void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, NULL, 0), OSSL_PARAM_END
    };
    return params;
}

#define MAC_FN(ID, name) \
    { OSSL_FUNC_MAC_##ID, (void (*)(void))p11prov_mac_##name }
static const OSSL_DISPATCH p11prov_mac_functions[] = {
    MAC_FN(NEWCTX, newctx),
    MAC_FN(FREECTX, freectx),
    MAC_FN(DUPCTX, dupctx),
    MAC_FN(INIT, init),
    MAC_FN(INIT_SKEY, init_skey),
    MAC_FN(UPDATE, update),
    MAC_FN(FINAL, final),
    MAC_FN(GET_CTX_PARAMS, get_ctx_params),
    MAC_FN(SET_CTX_PARAMS, set_ctx_params),
    MAC_FN(GETTABLE_CTX_PARAMS, gettable_ctx_params),
    MAC_FN(SETTABLE_CTX_PARAMS, settable_ctx_params),
    { 0, NULL }
};
#endif

CK_RV p11prov_register_macs(P11PROV_CTX *ctx, bool mechs[TBID_SIZE])
{
#if defined(OSSL_FUNC_MAC_INIT_SKEY)
    OSSL_ALGORITHM *algs;
    if (!mechs[TBID_SHA256_HMAC] && !mechs[TBID_SHA384_HMAC]
        && !mechs[TBID_SHA_1_HMAC])
        return CKR_OK;
    algs = OPENSSL_zalloc(2 * sizeof(*algs));
    if (algs == NULL) return CKR_HOST_MEMORY;
    algs[0] = (OSSL_ALGORITHM) { "HMAC", P11PROV_DEFAULT_PROPERTIES,
                                 p11prov_mac_functions,
                                 "PKCS11 HMAC with native symmetric keys" };
    return p11prov_ctx_add_algs(ctx, OSSL_OP_MAC, algs);
#else
    return CKR_OK;
#endif
}
