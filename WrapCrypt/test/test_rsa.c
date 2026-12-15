/* wrapcrypt smoke test: RSA keystore (wcr_rsa_create / wcr_rsa_load). */
#include "test_util.h"

#include <wrapcrypt/ec.h>
#include <openssl/pem.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>

#define RSA_DIR2 "wc_test_rsa2"
#define RSA_PW   "parola-de-test"

/* Compares two RSA public keys by their DER encoding. */
static int rsa_same_pub(RSA* a, RSA* b) {
	unsigned char* da = NULL, * db = NULL;
	int la = i2d_RSAPublicKey(a, &da);
	int lb = i2d_RSAPublicKey(b, &db);
	int eq = la > 0 && la == lb && memcmp(da, db, (size_t)la) == 0;
	OPENSSL_free(da);
	OPENSSL_free(db);
	return eq;
}

static void rsa_path(char* buf, size_t cap, const char* dir, const char* name, const char* suffix) {
	snprintf(buf, cap, "%s/%s%s", dir, name, suffix);
}

static void rsa_remove(const char* dir, const char* name) {
	char p[512];
	rsa_path(p, sizeof(p), dir, name, WCR_RSA_PRIV_SUFFIX);          remove(p);
	rsa_path(p, sizeof(p), dir, name, WCR_RSA_PUB_SUFFIX);           remove(p);
	rsa_path(p, sizeof(p), dir, name, WCR_RSA_PRIV_SUFFIX ".tmp");   remove(p);
	rsa_path(p, sizeof(p), dir, name, WCR_RSA_PUB_SUFFIX ".tmp");    remove(p);
	rsa_path(p, sizeof(p), dir, name, WCR_EC_PRIV_SUFFIX);           remove(p);
	rsa_path(p, sizeof(p), dir, name, WCR_EC_PUB_SUFFIX);            remove(p);
}

static int write_text(const char* path, const char* text) {
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	fputs(text, f);
	return fclose(f) == 0 ? 0 : -1;
}

/* Saves a valid but too small key (2048 bits) as an encrypted PKCS#8 file. */
static int write_small_key(const char* path, const char* password) {
	RSA* rsa = RSA_new();
	BIGNUM* e = BN_new();
	EVP_PKEY* pkey = EVP_PKEY_new();
	FILE* f = NULL;
	int ok = rsa && e && pkey &&
		BN_set_word(e, RSA_F4) &&
		RSA_generate_key_ex(rsa, 2048, e, NULL) &&
		EVP_PKEY_set1_RSA(pkey, rsa) &&
		(f = fopen(path, "wb")) != NULL &&
		PEM_write_PKCS8PrivateKey(f, pkey, EVP_aes_256_cbc(),
			(char*)password, (int)strlen(password), NULL, NULL);
	if (f && fclose(f) != 0) ok = 0;
	EVP_PKEY_free(pkey);
	BN_free(e);
	RSA_free(rsa);
	return ok ? 0 : -1;
}

void test_rsa(void) {
	RSA* first = NULL;
	RSA* second = NULL;
	RSA* other = NULL;
	EC_KEY* ec = NULL;
	char pw[] = RSA_PW;
	char p[512];
	unsigned char session[32], wrapped[512], unwrapped[512];
	int wlen, ulen, rc;

	printf("\n== RSA ==\n");
	MKDIR(RSA_DIR);
	MKDIR(RSA_DIR2);
	rsa_remove(RSA_DIR, "wrap");
	rsa_remove(RSA_DIR, "sign");
	rsa_remove(RSA_DIR2, "k");

	/* ---------- argument checks ---------- */
	other = (RSA*)1;   /* *out must be reset to NULL on every error after the NULL checks */
	check(wcr_rsa_create(NULL, "wrap", pw, 3072, &other) == WCR_ERR_ARGS, "RSA create: NULL dir -> ARGS");
	check(wcr_rsa_create(RSA_DIR, NULL, pw, 3072, &other) == WCR_ERR_ARGS, "RSA create: NULL name -> ARGS");
	check(wcr_rsa_create(RSA_DIR, "wrap", NULL, 3072, &other) == WCR_ERR_ARGS, "RSA create: NULL password -> ARGS");
	check(wcr_rsa_create(RSA_DIR, "wrap", pw, 3072, NULL) == WCR_ERR_ARGS, "RSA create: NULL out -> ARGS");
	check(wcr_rsa_create(RSA_DIR, "wrap", pw, 2048, &other) == WCR_ERR_ARGS && other == NULL,
		"RSA create: 2048 bits -> ARGS, *out = NULL");
	check(wcr_rsa_create(RSA_DIR, "wrap", pw, WCR_RSA_MAX_BITS + 1, &other) == WCR_ERR_ARGS,
		"RSA create: above WCR_RSA_MAX_BITS -> ARGS");
	check(wcr_rsa_create(RSA_DIR, "wrap", "", 3072, &other) == WCR_ERR_ARGS,
		"RSA create: empty password -> ARGS");

	check(wcr_rsa_create(RSA_DIR, "../evil", pw, 3072, &other) == WCR_ERR_ARGS,
		"RSA create: name \"../evil\" -> ARGS");
	check(wcr_rsa_create(RSA_DIR, "a/b", pw, 3072, &other) == WCR_ERR_ARGS,
		"RSA create: name with '/' -> ARGS");
	check(wcr_rsa_create(RSA_DIR, ".hidden", pw, 3072, &other) == WCR_ERR_ARGS,
		"RSA create: name starting with '.' -> ARGS");
	check(wcr_rsa_create(RSA_DIR, "", pw, 3072, &other) == WCR_ERR_ARGS,
		"RSA create: empty name -> ARGS");
	check(!file_exists("evil" WCR_RSA_PRIV_SUFFIX), "RSA create: nothing written outside the folder");

	check(wcr_rsa_load(NULL, "wrap", pw, &other) == WCR_ERR_ARGS, "RSA load: NULL dir -> ARGS");
	check(wcr_rsa_load(RSA_DIR, NULL, pw, &other) == WCR_ERR_ARGS, "RSA load: NULL name -> ARGS");
	check(wcr_rsa_load(RSA_DIR, "wrap", NULL, &other) == WCR_ERR_ARGS, "RSA load: NULL password -> ARGS");
	check(wcr_rsa_load(RSA_DIR, "wrap", pw, NULL) == WCR_ERR_ARGS, "RSA load: NULL out -> ARGS");
	other = (RSA*)1;
	check(wcr_rsa_load(RSA_DIR, "../evil", pw, &other) == WCR_ERR_ARGS && other == NULL,
		"RSA load: name \"../evil\" -> ARGS, *out = NULL");

	other = (RSA*)1;
	check(wcr_rsa_load(RSA_DIR, "wrap", pw, &other) == WCR_ERR_NOT_FOUND && other == NULL,
		"RSA load: no such key -> NOT_FOUND, *out = NULL");

	/* ---------- create ---------- */
	/* leftovers from an interrupted save must be cleaned up by create */
	rsa_path(p, sizeof(p), RSA_DIR, "wrap", WCR_RSA_PUB_SUFFIX ".tmp");  write_text(p, "stale");
	rsa_path(p, sizeof(p), RSA_DIR, "wrap", WCR_RSA_PRIV_SUFFIX ".tmp"); write_text(p, "stale");

	rc = wcr_rsa_create(RSA_DIR, "wrap", pw, 3072, &first);
	check(rc == WCR_OK && first != NULL, "RSA create: 3072-bit key \"wrap\" generated and saved");
	check(first && RSA_bits(first) == 3072, "RSA create: key is 3072 bits");
	check(strcmp(pw, RSA_PW) == 0, "RSA create: password buffer not modified");

	rsa_path(p, sizeof(p), RSA_DIR, "wrap", WCR_RSA_PRIV_SUFFIX);
	check(file_exists(p), "RSA create: private key file exists");
	rsa_path(p, sizeof(p), RSA_DIR, "wrap", WCR_RSA_PUB_SUFFIX);
	check(file_exists(p), "RSA create: public key file exists");
	rsa_path(p, sizeof(p), RSA_DIR, "wrap", WCR_RSA_PUB_SUFFIX ".tmp");
	check(!file_exists(p), "RSA create: stale public .tmp removed");
	rsa_path(p, sizeof(p), RSA_DIR, "wrap", WCR_RSA_PRIV_SUFFIX ".tmp");
	check(!file_exists(p), "RSA create: stale private .tmp removed");

	other = (RSA*)1;
	check(wcr_rsa_create(RSA_DIR, "wrap", pw, 3072, &other) == WCR_ERR_EXISTS && other == NULL,
		"RSA create: existing name -> EXISTS, *out = NULL");

	/* an EC key with the same name in the same folder must not collide with the RSA one */
	rc = wcr_ec_create(RSA_DIR, "wrap", pw, NID_X9_62_prime256v1, &ec);
	check(rc == WCR_OK && ec != NULL, "RSA + EC: EC key with the same name in the same folder is created");
	wcr_ec_free(&ec);
	rc = wcr_ec_load(RSA_DIR, "wrap", pw, &ec);
	check(rc == WCR_OK && ec != NULL, "RSA + EC: the EC key loads back");
	wcr_ec_free(&ec);

	/* ---------- load ---------- */
	rc = wcr_rsa_load(RSA_DIR, "wrap", pw, &second);
	check(rc == WCR_OK && second != NULL, "RSA load: reload from disk");
	check(first && second && rsa_same_pub(first, second),
		"RSA load: reloaded key matches (EXISTS and the EC key did not overwrite it)");
	check(second && RSA_check_key(second) == 1, "RSA load: private key is consistent");
	check(strcmp(pw, RSA_PW) == 0, "RSA load: password buffer not modified");

	other = (RSA*)1;
	check(wcr_rsa_load(RSA_DIR, "wrap", "parola-gresita", &other) == WCR_ERR_AUTH && other == NULL,
		"RSA load: wrong password -> AUTH, *out = NULL");
	check(wcr_rsa_load(RSA_DIR, "wrap", "", &other) == WCR_ERR_AUTH, "RSA load: empty password -> AUTH");
	ERR_clear_error();

	/* corrupt private key file */
	rsa_path(p, sizeof(p), RSA_DIR2, "k", WCR_RSA_PRIV_SUFFIX);
	write_text(p, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nnu e cheie\n-----END ENCRYPTED PRIVATE KEY-----\n");
	check(wcr_rsa_load(RSA_DIR2, "k", pw, &other) == WCR_ERR_AUTH && other == NULL,
		"RSA load: corrupt key file -> AUTH");
	ERR_clear_error();

	/* valid key, but below WCR_RSA_MIN_BITS */
	remove(p);
	check(write_small_key(p, pw) == 0, "RSA: wrote a 2048-bit test key");
	other = (RSA*)1;
	check(wcr_rsa_load(RSA_DIR2, "k", pw, &other) == WCR_ERR_FORMAT && other == NULL,
		"RSA load: 2048-bit key on disk -> FORMAT, *out = NULL");
	ERR_clear_error();

	/* ---------- the chat flow: OAEP wrap/unwrap of an AES session key ---------- */
	if (first && second && RAND_bytes(session, sizeof(session)) == 1) {
		wlen = RSA_public_encrypt(sizeof(session), session, wrapped, first, RSA_PKCS1_OAEP_PADDING);
		ulen = wlen > 0 ? RSA_private_decrypt(wlen, wrapped, unwrapped, second, RSA_PKCS1_OAEP_PADDING) : -1;
		check(ulen == (int)sizeof(session) && memcmp(session, unwrapped, sizeof(session)) == 0,
			"RSA: OAEP wrap/unwrap of a 32-byte session key");
	}
	else {
		check(0, "RSA: OAEP wrap/unwrap of a 32-byte session key");
	}

	/* ---------- wcr_rsa_free ---------- */
	wcr_rsa_free(NULL);
	other = NULL;
	wcr_rsa_free(&other);
	check(other == NULL, "RSA free: NULL and *key == NULL are ignored");
	wcr_rsa_free(&first);
	check(first == NULL, "RSA free: sets *key to NULL");
	wcr_rsa_free(&first);   /* double free through the same pointer is harmless */

	wcr_secure_wipe(session, sizeof(session));
	wcr_secure_wipe(unwrapped, sizeof(unwrapped));
	wcr_rsa_free(&second);
	rsa_remove(RSA_DIR, "wrap");
	rsa_remove(RSA_DIR2, "k");
}
