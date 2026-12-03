#ifndef WRAPCRYPT_KDF_H
#define WRAPCRYPT_KDF_H

#include <stddef.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#define WCR_PBKDF2_MIN_SALT 16
#define WCR_PBKDF2_MIN_ITERATIONS 1000

#ifdef __cplusplus
extern "C" {
#endif

    /*
     * HKDF (RFC 5869): derives out_len bytes of key material from ikm.
     *
     * Use it for inputs that are already strong keys (a master key, an ECDH
     * shared secret). Do NOT use it for passwords: it is fast on purpose and
     * gives no protection against brute force. Use wcr_pbkdf2 for passwords.
     *
     * alg       hash used for HMAC (WCR_HASH_SHA256 recommended)
     * salt      optional; NULL / 0 means hash_size(alg) zero bytes.
     *           A random per-use salt is recommended.
     * ikm       input key material; must be non-NULL, ikm_len > 0
     * info      optional context string binding the output to its purpose
     *           (e.g. "wrapcrypt file v1"); NULL / 0 allowed
     * out       caller-allocated buffer of out_len bytes
     * out_len   1 .. 255 * hash_size(alg)
     *
     * Returns 0 on success, -1 on error. On error, any bytes already written
     * to out are wiped. Intermediate secrets (PRK, T blocks) are always wiped.
     */
    WCR_MUST_CHECK int wcr_hkdf(wcr_hash_alg alg, const unsigned char* salt, size_t salt_len,
        const unsigned char* ikm, size_t ikm_len, const unsigned char* info, size_t info_len,
        unsigned char* out, size_t out_len);

    /*
     * PBKDF2 (RFC 8018): derives out_len bytes of key material from a password.
     *
     * Use it for passwords and other low-entropy secrets: it is slow on purpose
     * (iterations) so that brute force is expensive. For inputs that are already
     * strong keys use wcr_hkdf instead.
     *
     * alg         hash used for HMAC (WCR_HASH_SHA256 recommended)
     * password    must be non-NULL, password_len > 0
     * salt        random and unique per derived key; salt_len >= WCR_PBKDF2_MIN_SALT
     * iterations  WCR_PBKDF2_MIN_ITERATIONS .. INT_MAX. This is only the absolute
     *             floor; for new keys use at least 600000 with SHA-256 (OWASP 2023).
     * out         caller-allocated buffer of out_len bytes
     * out_len     1 .. INT_MAX. Keep it <= hash_size(alg): every extra block costs
     *             the full iteration count for you but not for an attacker.
     *             Derive further keys from the output with wcr_hkdf.
     *
     * Returns 0 on success, -1 on error. On error, out is wiped if derivation
     * was attempted.
     */
    WCR_MUST_CHECK int wcr_pbkdf2(wcr_hash_alg alg, const char* password, size_t password_len,
        const unsigned char* salt, size_t salt_len, unsigned iterations,
        unsigned char* out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_KDF_H */
