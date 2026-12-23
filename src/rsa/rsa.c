#include <wrapcrypt/rsa.h>
#include <wrapcrypt/common.h>
#include <internal/fsutil.h>
#include <wrapcrypt/hash.h>
#include <internal/hashutil.h>
#include <internal/pemutil.h>
#include <openssl/pem.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>

void wcr_rsa_free(RSA** key) {
	if (!key || !*key) return;
	RSA_free(*key);
	*key = NULL;
}

int wcr_rsa_load(const char* dir, const char* name,
	const char* password, RSA** out) {
	int rc;
	char* priv_path = NULL;
	FILE* fpriv = NULL;
	BIO* bio = NULL;
	RSA* rsa_keypair = NULL;

	if (!dir || !name || !password || !out) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*out = NULL;

	if (!wcr_valid_name(name)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	priv_path = wcr_join_path_suffix(dir, name, WCR_RSA_PRIV_SUFFIX);
	if (!priv_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	// the RSA private key also contains the exponents for the public key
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

	rsa_keypair = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, (void*)password);
	if (!rsa_keypair) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	if (RSA_bits(rsa_keypair) < WCR_RSA_MIN_BITS) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	*out = rsa_keypair;
	rsa_keypair = NULL;

	rc = WCR_OK;

cleanup:
	BIO_free(bio);
	bio = NULL;

	if (rc < 0) {
		RSA_free(rsa_keypair);
		rsa_keypair = NULL;
	}

	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	free(priv_path);
	priv_path = NULL;

	return rc;
}

static int save_rsa_keypair(RSA* rsa_keypair, const char* dir, const char* name,
	const char* password) {
	int rc;
	char* pub_path = NULL;
	char* priv_path = NULL;
	char* pub_tmp = NULL;
	char* priv_tmp = NULL;
	FILE* fpub = NULL;
	FILE* fpriv = NULL;
	BIO* bio = NULL;
	EVP_PKEY* pkey = NULL;

	if (strlen(password) > WCR_PEM_PASSWORD_MAX) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	pub_path = wcr_join_path_suffix(dir, name, WCR_RSA_PUB_SUFFIX);
	priv_path = wcr_join_path_suffix(dir, name, WCR_RSA_PRIV_SUFFIX);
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

	if (!PEM_write_bio_RSAPublicKey(bio, (const RSA*)rsa_keypair)) {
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
	if (!pkey || !EVP_PKEY_set1_RSA(pkey, rsa_keypair)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	/* PEM_write_RSAPrivateKey() uses MD5 for AES-256 CBC key generation
		D1 = MD5(password || salt)
		D2 = MD5(D1 || password || salt)
		aes_key = D1 || D2
	 */

	rc = wcr_write_private_pem(fpriv, pkey, password);
	if (rc < 0) goto cleanup;

	/* private first: it also holds the public key, so it is the one that must exist */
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

	/* still open only on an error path: wcr_commit_file closes them on success */
	if (fpub) {
		fclose(fpub);
		fpub = NULL;
	}

	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	if (rc != WCR_OK) {
		if (pub_tmp)  (void)remove(pub_tmp);
		if (priv_tmp) (void)remove(priv_tmp);
	}

	free(pub_path);
	pub_path = NULL;

	free(priv_path);
	priv_path = NULL;

	free(pub_tmp);
	pub_tmp = NULL;

	free(priv_tmp);
	priv_tmp = NULL;

	return rc;
}

int wcr_rsa_create(const char* dir, const char* name,
	const char* password, int bits, RSA** out) {
	int rc;
	char* priv_path = NULL;
	FILE* fpriv = NULL;
	RSA* rsa_keypair = NULL;
	BIGNUM* e = NULL;

	if (!dir || !name || !password || !out) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*out = NULL;

	if (!wcr_valid_name(name) || bits < WCR_RSA_MIN_BITS ||
		bits > WCR_RSA_MAX_BITS || password[0] == '\0') {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	// create the folder where the rsa key will be stored
	rc = wcr_init_folder(dir);
	if (rc < 0) goto cleanup;

	wcr_remove_stale_tmp(dir, name, WCR_RSA_PUB_SUFFIX);
	wcr_remove_stale_tmp(dir, name, WCR_RSA_PRIV_SUFFIX);

	// never overwrite an existing key
	priv_path = wcr_join_path_suffix(dir, name, WCR_RSA_PRIV_SUFFIX);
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

	//RSA_F4 public exponent for RSA key generation (e which in our case is 65537)
	e = BN_new();
	rsa_keypair = RSA_new();
	if (!e || !rsa_keypair) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!BN_set_word(e, RSA_F4) ||
		!RSA_generate_key_ex(rsa_keypair, bits, e, NULL)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = save_rsa_keypair(rsa_keypair, dir, name, password);
	if (rc < 0) goto cleanup;

	*out = rsa_keypair;
	rsa_keypair = NULL;

	rc = WCR_OK;

cleanup:
	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	free(priv_path);
	priv_path = NULL;

	BN_free(e);
	e = NULL;

	RSA_free(rsa_keypair);
	rsa_keypair = NULL;

	return rc;
}

size_t wcr_rsa_size(const RSA* key) {
	const BIGNUM* n = NULL;

	if (!key) {
		return 0;
	}

	RSA_get0_key(key, &n, NULL, NULL);
	if (!n) {
		return 0;
	}

	return (size_t)RSA_size(key);
}

int wcr_rsa_sign(RSA* key, wcr_hash_alg alg, const unsigned char* data,
	size_t len, unsigned char* sig, size_t* sig_len) {
	int rc;
	EVP_PKEY* rsa_evp = NULL;
	EVP_PKEY_CTX* ctx = NULL;
	const EVP_MD* md = NULL;
	int wipe_out = 0;
	size_t sig_cap = 0;

	if (!key || !data || !sig || !sig_len ||
		wcr_hash_size(alg) == 0 || len != wcr_hash_size(alg) ||
		*sig_len < wcr_rsa_size(key)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	sig_cap = *sig_len;
	wipe_out = 1;

	rsa_evp = EVP_PKEY_new();

	if (!rsa_evp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!EVP_PKEY_set1_RSA(rsa_evp, key)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	ctx = EVP_PKEY_CTX_new(rsa_evp, NULL);
	if (!ctx) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EVP_PKEY_sign_init(ctx) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_DIGEST) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_sign(ctx, sig, sig_len, data, len) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	EVP_PKEY_free(rsa_evp);
	EVP_PKEY_CTX_free(ctx);

	if (rc != WCR_OK && wipe_out) {
		wcr_secure_wipe(sig, sig_cap);
		*sig_len = 0;
	}

	return rc;
}

int wcr_rsa_verify(RSA* key, wcr_hash_alg alg, const unsigned char* data,
	size_t len, const unsigned char* sig, size_t sig_len) {
	int rc;
	int verify_rc;
	EVP_PKEY* rsa_evp = NULL;
	EVP_PKEY_CTX* ctx = NULL;
	const EVP_MD* md = NULL;

	if (!key || !data || !sig ||
		wcr_hash_size(alg) == 0 || len != wcr_hash_size(alg)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (sig_len != wcr_rsa_size(key)) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	rsa_evp = EVP_PKEY_new();
	if (!rsa_evp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!EVP_PKEY_set1_RSA(rsa_evp, key)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	ctx = EVP_PKEY_CTX_new(rsa_evp, NULL);
	if (!ctx) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EVP_PKEY_verify_init(ctx) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_DIGEST) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	verify_rc = EVP_PKEY_verify(ctx, sig, sig_len, data, len);
	if (verify_rc == 0) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}
	else if (verify_rc < 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	EVP_PKEY_free(rsa_evp);
	EVP_PKEY_CTX_free(ctx);

	return rc;
}

int wcr_rsa_encrypt(RSA* key, const unsigned char* in, size_t in_len,
	unsigned char* out, size_t* out_len) {
	int rc;
	const EVP_MD* md = EVP_sha256();
	EVP_PKEY* rsa_evp = NULL;
	EVP_PKEY_CTX* ctx = NULL;
	int wipe_out = 0;
	size_t out_cap = 0;
	size_t n = 0;
	size_t h_len = 0;

	if (!key || !in || !out || !out_len) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	n = wcr_rsa_size(key);
	h_len = (size_t)EVP_MD_size(md);

	if (n < 2 * h_len + 2 || in_len > n - 2 * h_len - 2 || *out_len < n) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	out_cap = *out_len;
	wipe_out = 1;

	rsa_evp = EVP_PKEY_new();
	if (!rsa_evp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!EVP_PKEY_set1_RSA(rsa_evp, key)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	ctx = EVP_PKEY_CTX_new(rsa_evp, NULL);
	if (!ctx) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EVP_PKEY_encrypt_init(ctx) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_encrypt(ctx, out, out_len, in, in_len) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	EVP_PKEY_free(rsa_evp);
	EVP_PKEY_CTX_free(ctx);

	if (rc != WCR_OK && wipe_out) {
		wcr_secure_wipe(out, out_cap);
		*out_len = 0;
	}

	return rc;
}

int wcr_rsa_decrypt(RSA* key, const unsigned char* in, size_t in_len,
	unsigned char* out, size_t* out_len) {
	int rc;
	const EVP_MD* md = EVP_sha256();
	EVP_PKEY* rsa_evp = NULL;
	EVP_PKEY_CTX* ctx = NULL;
	int wipe_out = 0;
	size_t out_cap = 0;
	size_t n = 0;

	if (!key || !in || !out || !out_len) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	n = wcr_rsa_size(key);

	if (n == 0 || *out_len < n) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (in_len != n) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	out_cap = *out_len;
	wipe_out = 1;

	rsa_evp = EVP_PKEY_new();
	if (!rsa_evp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!EVP_PKEY_set1_RSA(rsa_evp, key)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	ctx = EVP_PKEY_CTX_new(rsa_evp, NULL);
	if (!ctx) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EVP_PKEY_decrypt_init(ctx) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_decrypt(ctx, out, out_len, in, in_len) <= 0) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	EVP_PKEY_free(rsa_evp);
	EVP_PKEY_CTX_free(ctx);

	if (rc != WCR_OK && wipe_out) {
		wcr_secure_wipe(out, out_cap);
		*out_len = 0;
	}

	return rc;
}

