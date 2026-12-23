/* Key derivation for engine files: k_enc and k_mac from the caller's key. */
#include <internal/engine_int.h>
#include <wrapcrypt/kdf.h>
#include <string.h>

static const char INFO_ENC_V1[] = "wrapcrypt file v1 enc";
static const char INFO_MAC_V1[] = "wrapcrypt file v1 mac";

int wcr_mac_alg_allowed(wcr_hash_alg alg) {
	switch (alg) {
	case WCR_HASH_SHA256:
	case WCR_HASH_SHA384:
	case WCR_HASH_SHA512:
		return 1;
	default:
		return 0;
	}
}

int wcr_cipher_allowed(wcr_cipher cipher) {
	switch (cipher) {
	case WCR_CIPHER_AES:
		return 1;
	default:
		return 0;
	}
}

int wcr_derive_keys(wcr_hash_alg alg, const unsigned char* master, size_t master_len,
	const unsigned char salt[WCR_FILE_SALT_LEN], unsigned char k_enc[WCR_FILE_KEY_LEN],
	unsigned char k_mac[WCR_FILE_KEY_LEN]) {
	int rc;

	if (!master || (master_len != WCR_AES_128_BYTES &&
		master_len != WCR_AES_192_BYTES && master_len != WCR_AES_256_BYTES)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (!salt || !k_enc || !k_mac || !wcr_mac_alg_allowed(alg)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (wcr_hkdf(alg, salt, WCR_FILE_SALT_LEN, master, master_len,
		(const unsigned char*)INFO_ENC_V1, strlen(INFO_ENC_V1),
		k_enc, WCR_FILE_KEY_LEN) < 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (wcr_hkdf(alg, salt, WCR_FILE_SALT_LEN, master, master_len,
		(const unsigned char*)INFO_MAC_V1, strlen(INFO_MAC_V1),
		k_mac, WCR_FILE_KEY_LEN) < 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_secure_wipe(k_enc, WCR_FILE_KEY_LEN);
		wcr_secure_wipe(k_mac, WCR_FILE_KEY_LEN);
	}

	return rc;
}
