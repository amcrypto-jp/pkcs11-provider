# TLS key derivation with EVP_SKEY

This experimental implementation connects the multi derivation API proposed
in [OpenSSL PR #33082](https://github.com/openssl/openssl/pull/33082) to native
PKCS#11 key objects. It requires OpenSSL headers that define
`OSSL_FUNC_KDF_DERIVE_MULTI`.

`TLS13-KDF` uses `CKM_HKDF_DERIVE` for keys and `CKM_HKDF_DATA` for IVs.
The key and IV expansions use an empty context, even if transcript DATA
was previously supplied to the KDF context. An input traffic secret already
determines the direction, so both direction names refer to the same key.

`TLS1-PRF` uses `CKM_TLS12_KEY_AND_MAC_DERIVE` to derive both directions in
one token operation. It accepts a 48 byte master secret and the TLS seed
`key expansion || server_random || client_random`. The provider registers
this algorithm when the token advertises the required mechanism.

Derived keys have `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`; both
attributes are checked before a returned handle is retained. The key
getters return independent references that remain usable after the KDF
context is reset or freed. IV bytes belong to the KDF context.

## Scope and integration

Derivation supports SHA256 and SHA384. Named cipher support covers AES GCM
and CBC with 128, 192 or 256 bit keys. Generic secret outputs and TLS 1.2
MAC keys are limited to 64 bytes; IVs are limited to 16 bytes. TLS 1.2 IV
derivation requires cipher keys. KDF context duplication isn't implemented.

The existing TLS 1.3 raw and single SKEY interfaces remain available. Raw
TLS1-PRF calls delegate explicitly to the default provider, which must be
loaded. This supports the ordinary libssl handshake calls that pass their
parameters directly to `EVP_KDF_derive()`. General raw TLS1-PRF use with
parameters retained through separate setter calls isn't implemented here.
The native multi derivation operation never uses this delegation.

The OpenSSL change supplies a libcrypto API. Using it for TLS connections
also requires libssl integration, such as the additional commits proposed
in [OpenSSL PR #33168](https://github.com/openssl/openssl/pull/33168).
Earlier handshake secrets can still be supplied as bytes; this feature
doesn't imply that the entire TLS key schedule stays inside the token.

## HMAC consumption

The HMAC implementation accepts native key objects through
`EVP_MAC_init_SKEY()` and uses `C_SignInit` with `C_Sign`. It also accepts
raw HMAC keys for ordinary handshake operations, importing them as session
objects. SHA1, SHA256 and SHA384 are supported when the token provides the
corresponding mechanism.

Message data is currently buffered up to 1 MiB per operation so that a MAC
context can be duplicated without exporting token operation state. This
limit applies to general HMAC use as well as TLS. The special TLS CBC
padding interface isn't implemented; CBC connections require encrypt then
MAC. These are limitations of this initial implementation.

## Build and regression checks

Build as described in [BUILD.md](../BUILD.md), with `PKG_CONFIG_PATH`
selecting the OpenSSL build that provides the new API. With older headers,
the existing KDF registrations remain in use.

`tests/tkdf-multi` takes a provider configuration file as its first argument.
Its second argument is `baseline` to include the existing TLS 1.3 control,
or `multi` to run only the new interface checks. The test uses public RFC
vectors and mandatory `provider=pkcs11` fetches. Derived key values aren't
exported for comparison; the resulting cipher operations are compared
against the default provider.

The CBC cases also consume both derived MAC keys and compare their results
with the default provider. They exercise MAC context duplication and use
after the originating KDF context has been freed.

The implementation has been exercised with NSS 3.120. Other modules may
have different mechanism availability or key attribute requirements.
