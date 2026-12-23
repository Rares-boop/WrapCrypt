#include <wrapcrypt/ec.h>

#include <openssl/pem.h>
#include <openssl/obj_mac.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <wrapcrypt/common.h>
#include <internal/fsutil.h>
#include <internal/pemutil.h>
#include <limits.h>

static const int EC_ALLOWED_CURVES[] = {
	NID_X9_62_prime256v1,
	NID_secp384r1,
	NID_secp521r1
};

static int ec_allowed_curve(int nid) {

	for (size_t i = 0;i < sizeof(EC_ALLOWED_CURVES) / sizeof(EC_ALLOWED_CURVES[0]);i++) {
		if (EC_ALLOWED_CURVES[i] == nid) {
			return 1;
		}
	}

	return 0;
}

void wcr_ec_free(EC_KEY** key) {
	if (!key || !*key) return;
	EC_KEY_free(*key);
	*key = NULL;
}

int wcr_ec_load(const char* dir, const char* name, const char* password, EC_KEY** out) {
	int rc;
	char* priv_path = NULL;
	FILE* fpriv = NULL;
	BIO* bio = NULL;
	EC_KEY* ec_keypair = NULL;

	if (!dir || !name || !password || !out) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*out = NULL;

	if (!wcr_valid_name(name)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	priv_path = wcr_join_path_suffix(dir, name, WCR_EC_PRIV_SUFFIX);
	if (!priv_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	fpriv = fopen(priv_path, "rb");
	if (!fpriv) {
		if (errno == ENOENT) {
			rc = WCR_ERR_NOT_FOUND;
			goto cleanup;
		}
		else {
			rc = WCR_ERR_IO;
			goto cleanup;
		}
	}

	rc = wcr_bio_from_file(fpriv, &bio);
	if (rc < 0) goto cleanup;

	ec_keypair = PEM_read_bio_ECPrivateKey(bio, NULL, NULL, (void*)password);

	if (!ec_keypair) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	if (!ec_allowed_curve(EC_GROUP_get_curve_name(EC_KEY_get0_group(ec_keypair)))) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (EC_KEY_check_key(ec_keypair) != 1) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	*out = ec_keypair;
	ec_keypair = NULL;

	rc = WCR_OK;

cleanup:
	BIO_free(bio);
	bio = NULL;

	if (rc < 0) {
		wcr_ec_free(&ec_keypair);
	}

	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	free(priv_path);
	priv_path = NULL;

	return rc;
}

static int save_ec_keypair(EC_KEY* ec_keypair, const char* dir, const char* name,
	const char* password) {
	int rc;
	char* pub_path = NULL;
	char* pub_tmp = NULL;
	char* priv_path = NULL;
	char* priv_tmp = NULL;
	FILE* fpub = NULL, * fpriv = NULL;
	BIO* bio = NULL;
	EVP_PKEY* pkey = NULL;

	if (!ec_keypair || !dir || !name || !password || strlen(password) == 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (strlen(password) > WCR_PEM_PASSWORD_MAX) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	pub_path = wcr_join_path_suffix(dir, name, WCR_EC_PUB_SUFFIX);
	priv_path = wcr_join_path_suffix(dir, name, WCR_EC_PRIV_SUFFIX);
	pub_tmp = pub_path ? wcr_tmp_path(pub_path) : NULL;
	priv_tmp = priv_path ? wcr_tmp_path(priv_path) : NULL;

	if (!pub_path || !priv_path || !pub_tmp || !priv_tmp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	fpub = fopen(pub_tmp, "wb");
	if (!fpub) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	bio = BIO_new(BIO_s_mem());
	if (!bio) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!PEM_write_bio_EC_PUBKEY(bio, ec_keypair)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = wcr_bio_to_file(bio, fpub);
	if (rc < 0) goto cleanup;

	fpriv = fopen(priv_tmp, "wb");
	if (!fpriv) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	pkey = EVP_PKEY_new();
	if (!pkey || !EVP_PKEY_set1_EC_KEY(pkey, ec_keypair)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	/* PEM_write_ECPrivateKey() uses MD5 for AES-256 CBC key generation
		D1 = MD5(password || salt)
		D2 = MD5(D1 || password || salt)
		aes_key = D1 || D2
	 */

	rc = wcr_write_private_pem(fpriv, pkey, password);
	if (rc < 0) goto cleanup;

	rc = wcr_commit_file(&fpriv, priv_tmp, priv_path);
	if (rc < 0) goto cleanup;

	rc = wcr_commit_file(&fpub, pub_tmp, pub_path);
	if (rc < 0) goto cleanup;

	rc = WCR_OK;

cleanup:
	BIO_free(bio);
	bio = NULL;

	EVP_PKEY_free(pkey);
	pkey = NULL;

	if (fpub) {
		fclose(fpub);
		fpub = NULL;
	}

	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	if (rc < 0) {
		if (pub_tmp) remove(pub_tmp);
		if (priv_tmp) remove(priv_tmp);
	}

	free(pub_path);
	pub_path = NULL;

	free(pub_tmp);
	pub_tmp = NULL;

	free(priv_path);
	priv_path = NULL;

	free(priv_tmp);
	priv_tmp = NULL;

	return rc;
}

int wcr_ec_generate(int nid, EC_KEY** out) {
	int rc;
	EC_KEY* ec_keypair = NULL;

	if (!out) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*out = NULL;

	if (!ec_allowed_curve(nid)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	ec_keypair = EC_KEY_new_by_curve_name(nid);
	if (!ec_keypair) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EC_KEY_generate_key(ec_keypair) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	*out = ec_keypair;
	ec_keypair = NULL;

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_ec_free(&ec_keypair);
	}

	return rc;
}

int wcr_ec_create(const char* dir, const char* name,
	const char* password, int nid, EC_KEY** out) {
	int rc;
	char* priv_path = NULL;
	FILE* fpriv = NULL;
	EC_KEY* ec_keypair = NULL;

	if (!dir || !name || !password || !out) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*out = NULL;

	if (!wcr_valid_name(name) || !ec_allowed_curve(nid) || password[0] == '\0') {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	rc = wcr_init_folder(dir);
	if (rc < 0) goto cleanup;

	wcr_remove_stale_tmp(dir, name, WCR_EC_PUB_SUFFIX);
	wcr_remove_stale_tmp(dir, name, WCR_EC_PRIV_SUFFIX);

	priv_path = wcr_join_path_suffix(dir, name, WCR_EC_PRIV_SUFFIX);
	if (!priv_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	fpriv = fopen(priv_path, "rb");
	if (fpriv) {
		rc = WCR_ERR_EXISTS;
		goto cleanup;
	}
	if (errno != ENOENT) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = wcr_ec_generate(nid, &ec_keypair);
	if (rc < 0) goto cleanup;

	rc = save_ec_keypair(ec_keypair, dir, name, password);
	if (rc < 0) goto cleanup;

	*out = ec_keypair;
	ec_keypair = NULL;

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_ec_free(&ec_keypair);
	}

	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	free(priv_path);
	priv_path = NULL;

	return rc;
}

int wcr_ec_export_public(const EC_KEY* key,
	unsigned char* out, size_t* out_len) {
	int rc;
	const EC_GROUP* group = NULL;
	const EC_POINT* point = NULL;
	size_t need = 0;

	if (!key || !out || !out_len) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	group = EC_KEY_get0_group(key);
	point = EC_KEY_get0_public_key(key);

	if (!group || !point) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	need = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
	if (need == 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (*out_len < need) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
		out, *out_len, NULL) != need) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	*out_len = need;
	rc = WCR_OK;

cleanup:
	return rc;
}

int wcr_ec_import_public(int nid,
	const unsigned char* in, size_t in_len, EC_KEY** out) {
	int rc;
	EC_KEY* ec_key = NULL;

	if (!out) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*out = NULL;

	if (!in || in_len == 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (!ec_allowed_curve(nid)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (in[0] != 0x04) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	ec_key = EC_KEY_new_by_curve_name(nid);
	if (!ec_key) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EC_KEY_oct2key(ec_key, in, in_len, NULL) != 1) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (EC_KEY_check_key(ec_key) != 1) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	*out = ec_key;
	ec_key = NULL;

	rc = WCR_OK;

cleanup:
	EC_KEY_free(ec_key);
	return rc;
}
