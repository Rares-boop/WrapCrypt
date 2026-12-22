#include <wrapcrypt/ecdh.h>
#include <wrapcrypt/kdf.h>
#include <openssl/ec.h>

#define ECDH_MAX_SECRET_LEN 66   /* P-521: (521 + 7) / 8 */

int wcr_ecdh_derive(const EC_KEY* key, const EC_KEY* peer, wcr_hash_alg alg,
	const unsigned char* salt, size_t salt_len,
	const unsigned char* info, size_t info_len,
	unsigned char* out, size_t out_len) {
	int rc;
	const EC_GROUP* group = NULL;
	const EC_GROUP* peer_group = NULL;
	const EC_POINT* peer_point = NULL;
	unsigned char secret[ECDH_MAX_SECRET_LEN];
	size_t secret_len = 0;
	size_t h_len = wcr_hash_size(alg);
	int wipe_out = 0;

	if (!key || !peer || !out || out_len == 0 ||
		(!salt && salt_len > 0) || (!info && info_len > 0) ||
		h_len == 0 || out_len > 255 * h_len) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	// Elliptic curve eq Q = d * G
	// Q - public key
	// d - private key
	// G - generator point, stored in the GROUP with the rest of the curve
	group = EC_KEY_get0_group(key);  // curve of the key we own
	peer_group = EC_KEY_get0_group(peer); // curve of the peer key
	peer_point = EC_KEY_get0_public_key(peer); // Q public key from the peer
	if (!group || !peer_group || !peer_point ||
		!EC_KEY_get0_private_key(key)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (EC_GROUP_cmp(group, peer_group, NULL) != 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (EC_KEY_check_key(peer) != 1) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	wipe_out = 1;

	secret_len = (size_t)(EC_GROUP_get_degree(group) + 7) / 8;
	if (secret_len > sizeof(secret)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (ECDH_compute_key(secret, secret_len, peer_point, key, NULL) != (int)secret_len) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = wcr_hkdf(alg, salt, salt_len, secret, secret_len,
		info, info_len, out, out_len);
	if (rc < 0) goto cleanup;

	rc = WCR_OK;
	
cleanup:
	wcr_secure_wipe(secret, sizeof(secret));

	if (rc != WCR_OK && wipe_out) {
		wcr_secure_wipe(out, out_len);
	}

	return rc;
}
