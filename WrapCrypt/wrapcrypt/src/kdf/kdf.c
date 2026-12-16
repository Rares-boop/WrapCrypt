#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <openssl/hmac.h>
#include <wrapcrypt/kdf.h>
#include <wrapcrypt/hash.h>
#include <wrapcrypt/common.h> 
#include <internal/hashutil.h>

int wcr_hkdf(wcr_hash_alg alg, const unsigned char* salt, size_t salt_len,
    const unsigned char* ikm, size_t ikm_len, const unsigned char* info, size_t info_len,
    unsigned char* out, size_t out_len) {
    int rc = -1;
    unsigned char prk[WCR_HASH_MAX_SIZE] = { 0 };
    const EVP_MD* md = NULL;
    HMAC_CTX* ctx = NULL;
    unsigned char t[WCR_HASH_MAX_SIZE] = { 0 };
    unsigned char zeros[WCR_HASH_MAX_SIZE] = { 0 };
    size_t hash_len = wcr_hash_size(alg), done = 0, take;

    if (!ikm || ikm_len == 0 || (!info && info_len > 0) ||
        (!salt && salt_len > 0) || !out ||
        out_len == 0 || hash_len == 0 || out_len > 255 * hash_len) {
        fprintf(stderr, "Invalid arguments for KDF\n");
        goto cleanup;
    }

    if (salt_len > INT_MAX || ikm_len > INT_MAX || info_len > INT_MAX) {
        fprintf(stderr, "Invalid arguments for KDF\n");
        goto cleanup;
    }

    if (!salt || salt_len == 0) {
        salt = zeros;
        salt_len = hash_len;
    }

    /* Extract step */
    if (wcr_hmac(alg, salt, salt_len, ikm, ikm_len, prk) != 0) {
        fprintf(stderr, "HMAC on prk failed\n");
        goto cleanup;
    }

    /* Expand step */

    md = wcr_md_for(alg);
    if (!md) {
        fprintf(stderr, "MD failed for KDF\n");
        goto cleanup;
    }

    ctx = HMAC_CTX_new();
    if (!ctx) {
        fprintf(stderr, "CTX for expand could not be initialized\n");
        goto cleanup;
    }

    for (unsigned char i = 1;done < out_len;i++) {
        if (HMAC_Init_ex(ctx, prk, (int) hash_len, md, NULL) != 1) {
            fprintf(stderr, "HMAC init failed at %d\n", i);
            goto cleanup;
        }

        if (i > 1) {
            if (HMAC_Update(ctx, t, hash_len) != 1) {
                fprintf(stderr, "HMAC update failed at %d\n", i);
                goto cleanup;
            }
        }

        if (HMAC_Update(ctx, info, info_len) != 1) {
            fprintf(stderr, "HMAC update failed at %d\n", i);
            goto cleanup;
        }

        if (HMAC_Update(ctx, &i, 1) != 1) {
            fprintf(stderr, "HMAC update failed at %d\n", i);
            goto cleanup;
        }

        if (HMAC_Final(ctx, t, NULL) != 1) {
            fprintf(stderr, "HMAC final failed at %d\n", i);
            goto cleanup;
        }

        take = out_len - done < hash_len ? out_len - done : hash_len;
        memcpy(out + done, t, take);

        done += take;
    }

    rc = 0;

cleanup:
    HMAC_CTX_free(ctx);

    if (rc != 0 && out) {
        wcr_secure_wipe(out, done);
    }

    wcr_secure_wipe(prk, WCR_HASH_MAX_SIZE);
    wcr_secure_wipe(t, WCR_HASH_MAX_SIZE);

    return rc;
}

int wcr_pbkdf2(wcr_hash_alg alg, const char* password, size_t password_len,
    const unsigned char* salt, size_t salt_len, unsigned iterations,
    unsigned char* out, size_t out_len) {
    int rc = -1;
    const EVP_MD* md = NULL;

    if (!password || password_len == 0 ||
        !salt || salt_len < WCR_PBKDF2_MIN_SALT || !out ||
        out_len == 0) {
        fprintf(stderr, "Invalid arguments for PBKDF2\n");
        goto cleanup;
    }

    if (password_len > INT_MAX || salt_len > INT_MAX || out_len > INT_MAX ||
        iterations < WCR_PBKDF2_MIN_ITERATIONS || iterations > INT_MAX) {
        fprintf(stderr, "Invalid arguments for PBKDF2\n");
        goto cleanup;
    }

    md = wcr_md_for(alg);
    if (!md) {
        fprintf(stderr, "MD for PBKDF2 not set\n");
        goto cleanup;
    }

    if (PKCS5_PBKDF2_HMAC(password, (int) password_len, salt, (int) salt_len,
        (int) iterations, md, (int) out_len, out) != 1) {
        fprintf(stderr, "Error generating PBKDF2 key\n");
        wcr_secure_wipe(out, out_len);
        goto cleanup;
    }

    rc = 0;

cleanup:
    return rc;
}
