/* wrapcrypt smoke test: EC keystore (wcr_ec_create / wcr_ec_load / wcr_ec_generate). */
#include "test_util.h"

#include <wrapcrypt/ec.h>
#include <openssl/pem.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#define EC_DIR2 "wc_test_ec2"
#define EC_PW   "parola-de-test"

static void ec_path(char* buf, size_t cap, const char* dir, const char* name, const char* suffix) {
	snprintf(buf, cap, "%s/%s%s", dir, name, suffix);
}

static void ec_remove(const char* dir, const char* name) {
	char p[512];
	ec_path(p, sizeof(p), dir, name, WCR_EC_PRIV_SUFFIX);          remove(p);
	ec_path(p, sizeof(p), dir, name, WCR_EC_PUB_SUFFIX);           remove(p);
	ec_path(p, sizeof(p), dir, name, WCR_EC_PRIV_SUFFIX ".tmp");   remove(p);
	ec_path(p, sizeof(p), dir, name, WCR_EC_PUB_SUFFIX ".tmp");    remove(p);
}

static int write_text(const char* path, const char* text) {
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	fputs(text, f);
	return fclose(f) == 0 ? 0 : -1;
}

static int ec_curve(const EC_KEY* key) {
	return EC_GROUP_get_curve_name(EC_KEY_get0_group(key));
}

/* Same public point on the same curve. */
static int ec_same_pub(const EC_KEY* a, const EC_KEY* b) {
	const EC_GROUP* g = EC_KEY_get0_group(a);
	return ec_curve(a) == ec_curve(b) &&
		EC_POINT_cmp(g, EC_KEY_get0_public_key(a), EC_KEY_get0_public_key(b), NULL) == 0;
}

/* Saves a valid key on a curve wrapcrypt does not accept, as encrypted PKCS#8. */
static int write_key_on_curve(const char* path, int nid, const char* password) {
	EC_KEY* ec = EC_KEY_new_by_curve_name(nid);
	EVP_PKEY* pkey = EVP_PKEY_new();
	FILE* f = NULL;
	int ok = ec && pkey &&
		EC_KEY_generate_key(ec) == 1 &&
		EVP_PKEY_set1_EC_KEY(pkey, ec) &&
		(f = fopen(path, "wb")) != NULL &&
		PEM_write_PKCS8PrivateKey(f, pkey, EVP_aes_256_cbc(),
			(char*)password, (int)strlen(password), NULL, NULL);
	if (f && fclose(f) != 0) ok = 0;
	EVP_PKEY_free(pkey);
	EC_KEY_free(ec);
	return ok ? 0 : -1;
}

/* Signs and verifies a digest: the loaded private key really matches the public one. */
static int ec_sign_roundtrip(EC_KEY* signer, EC_KEY* verifier) {
	unsigned char digest[32];
	unsigned char sig[256];
	unsigned int sig_len = sizeof(sig);
	if (RAND_bytes(digest, sizeof(digest)) != 1) return 0;
	if (ECDSA_size(signer) > (int)sizeof(sig)) return 0;
	if (ECDSA_sign(0, digest, sizeof(digest), sig, &sig_len, signer) != 1) return 0;
	return ECDSA_verify(0, digest, sizeof(digest), sig, (int)sig_len, verifier) == 1;
}

void test_ec(void) {
	EC_KEY* sign_key = NULL;
	EC_KEY* loaded = NULL;
	EC_KEY* other = NULL;
	EC_KEY* eph = NULL;
	char pw[] = EC_PW;
	char p[512];
	int rc;
	static const int curves[] = { NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1 };
	static const char* curve_names[] = { "P-256", "P-384", "P-521" };
	char what[128];
	size_t i;

	printf("\n== EC ==\n");
	MKDIR(EC_DIR);
	MKDIR(EC_DIR2);
	ec_remove(EC_DIR, "sign");
	ec_remove(EC_DIR, "dh");
	ec_remove(EC_DIR2, "k");
	for (i = 0; i < 3; i++) ec_remove(EC_DIR2, curve_names[i]);

	/* ---------- argument checks ---------- */
	other = (EC_KEY*)1;   /* *out must be reset to NULL on every error after the NULL checks */
	check(wcr_ec_create(NULL, "sign", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS, "EC create: NULL dir -> ARGS");
	check(wcr_ec_create(EC_DIR, NULL, pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS, "EC create: NULL name -> ARGS");
	check(wcr_ec_create(EC_DIR, "sign", NULL, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS, "EC create: NULL password -> ARGS");
	check(wcr_ec_create(EC_DIR, "sign", pw, NID_X9_62_prime256v1, NULL) == WCR_ERR_ARGS, "EC create: NULL out -> ARGS");
	check(wcr_ec_create(EC_DIR, "sign", "", NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS && other == NULL,
		"EC create: empty password -> ARGS, *out = NULL");
	other = (EC_KEY*)1;
	check(wcr_ec_create(EC_DIR, "sign", pw, NID_secp256k1, &other) == WCR_ERR_ARGS && other == NULL,
		"EC create: secp256k1 (not allowed) -> ARGS, *out = NULL");
	check(wcr_ec_create(EC_DIR, "sign", pw, NID_X9_62_prime192v1, &other) == WCR_ERR_ARGS,
		"EC create: P-192 (not allowed) -> ARGS");
	check(wcr_ec_create(EC_DIR, "sign", pw, 0, &other) == WCR_ERR_ARGS, "EC create: nid 0 -> ARGS");

	/* names that would escape the folder or hide the file */
	check(wcr_ec_create(EC_DIR, "../evil", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS,
		"EC create: name \"../evil\" -> ARGS");
	check(wcr_ec_create(EC_DIR, "a/b", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS,
		"EC create: name with '/' -> ARGS");
	check(wcr_ec_create(EC_DIR, "a\\b", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS,
		"EC create: name with '\\' -> ARGS");
	check(wcr_ec_create(EC_DIR, ".hidden", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS,
		"EC create: name starting with '.' -> ARGS");
	check(wcr_ec_create(EC_DIR, "", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_ARGS,
		"EC create: empty name -> ARGS");
	check(!file_exists("evil" WCR_EC_PRIV_SUFFIX), "EC create: nothing written outside the folder");

	check(wcr_ec_load(NULL, "sign", pw, &other) == WCR_ERR_ARGS, "EC load: NULL dir -> ARGS");
	check(wcr_ec_load(EC_DIR, NULL, pw, &other) == WCR_ERR_ARGS, "EC load: NULL name -> ARGS");
	check(wcr_ec_load(EC_DIR, "sign", NULL, &other) == WCR_ERR_ARGS, "EC load: NULL password -> ARGS");
	check(wcr_ec_load(EC_DIR, "sign", pw, NULL) == WCR_ERR_ARGS, "EC load: NULL out -> ARGS");
	other = (EC_KEY*)1;
	check(wcr_ec_load(EC_DIR, "../evil", pw, &other) == WCR_ERR_ARGS && other == NULL,
		"EC load: name \"../evil\" -> ARGS, *out = NULL");

	other = (EC_KEY*)1;
	check(wcr_ec_load(EC_DIR, "sign", pw, &other) == WCR_ERR_NOT_FOUND && other == NULL,
		"EC load: no such key -> NOT_FOUND, *out = NULL");

	/* ---------- create + load on every allowed curve ---------- */
	for (i = 0; i < 3; i++) {
		EC_KEY* created = NULL;
		EC_KEY* reloaded = NULL;
		rc = wcr_ec_create(EC_DIR2, curve_names[i], pw, curves[i], &created);
		snprintf(what, sizeof(what), "EC %s: create", curve_names[i]);
		check(rc == WCR_OK && created && ec_curve(created) == curves[i], what);
		rc = wcr_ec_load(EC_DIR2, curve_names[i], pw, &reloaded);
		snprintf(what, sizeof(what), "EC %s: load returns the same key", curve_names[i]);
		check(rc == WCR_OK && created && reloaded && ec_same_pub(created, reloaded), what);
		snprintf(what, sizeof(what), "EC %s: loaded private key signs, created key verifies", curve_names[i]);
		check(created && reloaded && ec_sign_roundtrip(reloaded, created), what);
		wcr_ec_free(&created);
		wcr_ec_free(&reloaded);
	}

	/* ---------- create ---------- */
	ec_path(p, sizeof(p), EC_DIR, "sign", WCR_EC_PUB_SUFFIX ".tmp");  write_text(p, "stale");
	ec_path(p, sizeof(p), EC_DIR, "sign", WCR_EC_PRIV_SUFFIX ".tmp"); write_text(p, "stale");

	rc = wcr_ec_create(EC_DIR, "sign", pw, NID_X9_62_prime256v1, &sign_key);
	check(rc == WCR_OK && sign_key != NULL, "EC create: P-256 key \"sign\" generated and saved");
	check(strcmp(pw, EC_PW) == 0, "EC create: password buffer not modified");

	ec_path(p, sizeof(p), EC_DIR, "sign", WCR_EC_PRIV_SUFFIX);
	check(file_exists(p), "EC create: private key file exists");
	ec_path(p, sizeof(p), EC_DIR, "sign", WCR_EC_PUB_SUFFIX);
	check(file_exists(p), "EC create: public key file exists");
	ec_path(p, sizeof(p), EC_DIR, "sign", WCR_EC_PUB_SUFFIX ".tmp");
	check(!file_exists(p), "EC create: stale public .tmp removed");
	ec_path(p, sizeof(p), EC_DIR, "sign", WCR_EC_PRIV_SUFFIX ".tmp");
	check(!file_exists(p), "EC create: stale private .tmp removed");

	other = (EC_KEY*)1;
	check(wcr_ec_create(EC_DIR, "sign", pw, NID_X9_62_prime256v1, &other) == WCR_ERR_EXISTS && other == NULL,
		"EC create: existing name -> EXISTS, *out = NULL");

	/* a second role in the same folder is a different key */
	rc = wcr_ec_create(EC_DIR, "dh", pw, NID_X9_62_prime256v1, &other);
	check(rc == WCR_OK && other && sign_key && !ec_same_pub(other, sign_key),
		"EC create: \"dh\" next to \"sign\" is a separate key");
	wcr_ec_free(&other);

	/* ---------- load ---------- */
	rc = wcr_ec_load(EC_DIR, "sign", pw, &loaded);
	check(rc == WCR_OK && loaded && sign_key && ec_same_pub(sign_key, loaded),
		"EC load: \"sign\" matches the created key (EXISTS did not overwrite it)");
	check(strcmp(pw, EC_PW) == 0, "EC load: password buffer not modified");

	other = (EC_KEY*)1;
	check(wcr_ec_load(EC_DIR, "sign", "parola-gresita", &other) == WCR_ERR_AUTH && other == NULL,
		"EC load: wrong password -> AUTH, *out = NULL");
	check(wcr_ec_load(EC_DIR, "sign", "", &other) == WCR_ERR_AUTH, "EC load: empty password -> AUTH");
	ERR_clear_error();

	ec_path(p, sizeof(p), EC_DIR2, "k", WCR_EC_PRIV_SUFFIX);
	write_text(p, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nnu e cheie\n-----END ENCRYPTED PRIVATE KEY-----\n");
	check(wcr_ec_load(EC_DIR2, "k", pw, &other) == WCR_ERR_AUTH && other == NULL,
		"EC load: corrupt key file -> AUTH");
	ERR_clear_error();

	remove(p);
	check(write_key_on_curve(p, NID_secp256k1, pw) == 0, "EC: wrote a secp256k1 test key");
	other = (EC_KEY*)1;
	check(wcr_ec_load(EC_DIR2, "k", pw, &other) == WCR_ERR_FORMAT && other == NULL,
		"EC load: key on a curve not allowed -> FORMAT, *out = NULL");
	ERR_clear_error();
	ec_remove(EC_DIR2, "k");

	/* ---------- generate (memory only) ---------- */
	other = (EC_KEY*)1;
	check(wcr_ec_generate(NID_secp256k1, &other) == WCR_ERR_ARGS && other == NULL,
		"EC generate: curve not allowed -> ARGS, *out = NULL");
	check(wcr_ec_generate(NID_X9_62_prime256v1, NULL) == WCR_ERR_ARGS, "EC generate: NULL out -> ARGS");
	rc = wcr_ec_generate(NID_secp384r1, &eph);
	check(rc == WCR_OK && eph && ec_curve(eph) == NID_secp384r1 && EC_KEY_check_key(eph) == 1,
		"EC generate: valid P-384 key in memory");
	check(eph && ec_sign_roundtrip(eph, eph), "EC generate: key signs and verifies");

	/* ---------- wcr_ec_free ---------- */
	wcr_ec_free(NULL);
	other = NULL;
	wcr_ec_free(&other);
	check(other == NULL, "EC free: NULL and *key == NULL are ignored");
	wcr_ec_free(&eph);
	check(eph == NULL, "EC free: sets *key to NULL");
	wcr_ec_free(&eph);

	wcr_ec_free(&sign_key);
	wcr_ec_free(&loaded);
	ec_remove(EC_DIR, "sign");
	ec_remove(EC_DIR, "dh");
	for (i = 0; i < 3; i++) ec_remove(EC_DIR2, curve_names[i]);
}
