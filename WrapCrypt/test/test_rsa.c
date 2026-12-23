/* wrapcrypt smoke test: RSA keystore (create / load), RSA-PSS sign / verify, RSA-OAEP encrypt / decrypt. */
#include "test_util.h"

#include <wrapcrypt/ec.h>
#include <wrapcrypt/hash.h>
#include <openssl/err.h>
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

/* Sign/verify tests with a loaded private key: size, PSS sign/verify, tampering, error codes. */
static void test_rsa_sign_verify(RSA* priv) {
	static const unsigned char msg[] = "mesaj de semnat";
	unsigned char h256[32], h512[64];
	unsigned char sig[1024];
	unsigned char sig2[1024];
	size_t sig_len, sig2_len, i;
	size_t n = wcr_rsa_size(priv);
	RSA* pub = NULL;
	RSA* empty = NULL;
	int all_zero;

	/* ---------- wcr_rsa_size ---------- */
	check(wcr_rsa_size(NULL) == 0, "RSA size: NULL -> 0");
	empty = RSA_new();
	check(empty && wcr_rsa_size(empty) == 0, "RSA size: empty RSA_new() key -> 0");
	RSA_free(empty);
	check(n == (size_t)RSA_bits(priv) / 8, "RSA size: modulus size in bytes (3072 bits -> 384)");

	check(wcr_hash(WCR_HASH_SHA256, msg, sizeof(msg) - 1, h256) == WCR_OK &&
		wcr_hash(WCR_HASH_SHA512, msg, sizeof(msg) - 1, h512) == WCR_OK,
		"RSA sign: hashes of the test message computed");

	pub = RSAPublicKey_dup(priv);
	check(pub != NULL, "RSA sign: public-only copy of the key");

	/* ---------- sign: argument checks ---------- */
	sig_len = sizeof(sig);
	check(wcr_rsa_sign(NULL, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "RSA sign: NULL key -> ARGS");
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, NULL, 32, sig, &sig_len) == WCR_ERR_ARGS, "RSA sign: NULL hash -> ARGS");
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 32, NULL, &sig_len) == WCR_ERR_ARGS, "RSA sign: NULL sig -> ARGS");
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 32, sig, NULL) == WCR_ERR_ARGS, "RSA sign: NULL sig_len -> ARGS");
	check(wcr_rsa_sign(priv, (wcr_hash_alg)99, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "RSA sign: unknown alg -> ARGS");
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 31, sig, &sig_len) == WCR_ERR_ARGS, "RSA sign: hash length != digest size -> ARGS");
	check(wcr_rsa_sign(priv, WCR_HASH_SHA512, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "RSA sign: SHA-256 hash with alg SHA-512 -> ARGS");

	/* too small buffer: ARGS, and the caller's buffer is not touched */
	memset(sig, 0xAA, sizeof(sig));
	sig_len = n - 1;
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS && sig_len == n - 1 && sig[0] == 0xAA,
		"RSA sign: buffer smaller than wcr_rsa_size -> ARGS, buffer untouched");

	/* ---------- sign + verify ---------- */
	sig_len = sizeof(sig);
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_OK && sig_len == n,
		"RSA sign: SHA-256 hash signed, signature is wcr_rsa_size bytes");
	check(wcr_rsa_verify(priv, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_OK,
		"RSA verify: valid signature with the private key -> OK");
	check(pub && wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_OK,
		"RSA verify: valid signature with a public-only key -> OK");

	/* PSS is randomized: signing the same hash twice gives different signatures, both valid */
	sig2_len = sizeof(sig2);
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 32, sig2, &sig2_len) == WCR_OK &&
		sig2_len == sig_len && memcmp(sig, sig2, sig_len) != 0 &&
		wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig2, sig2_len) == WCR_OK,
		"RSA sign: PSS is randomized, two signatures differ and both verify");

	/* exact capacity is enough */
	sig2_len = n;
	check(wcr_rsa_sign(priv, WCR_HASH_SHA256, h256, 32, sig2, &sig2_len) == WCR_OK && sig2_len == n,
		"RSA sign: buffer of exactly wcr_rsa_size bytes is enough");

	/* SHA-512 round trip */
	sig2_len = sizeof(sig2);
	check(wcr_rsa_sign(priv, WCR_HASH_SHA512, h512, 64, sig2, &sig2_len) == WCR_OK &&
		wcr_rsa_verify(pub, WCR_HASH_SHA512, h512, 64, sig2, sig2_len) == WCR_OK,
		"RSA sign/verify: SHA-512 round trip");

	/* ---------- verify: tampering -> AUTH ---------- */
	sig[0] ^= 0x01;
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "RSA verify: first bit of the signature flipped -> AUTH");
	sig[0] ^= 0x01;
	sig[sig_len - 1] ^= 0x80;
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "RSA verify: last bit of the signature flipped -> AUTH");
	sig[sig_len - 1] ^= 0x80;

	h256[5] ^= 0x01;
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "RSA verify: different hash -> AUTH");
	h256[5] ^= 0x01;

	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len - 1) == WCR_ERR_AUTH, "RSA verify: signature one byte short -> AUTH");
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len + 1) == WCR_ERR_AUTH, "RSA verify: signature one byte long -> AUTH");
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, 0) == WCR_ERR_AUTH, "RSA verify: empty signature -> AUTH");

	/* SHA-512 signature checked as SHA-256 over the first 32 bytes of the same hash */
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h512, 32, sig2, sig2_len) == WCR_ERR_AUTH,
		"RSA verify: signature made with SHA-512 does not verify as SHA-256 -> AUTH");

	/* ---------- verify: argument checks ---------- */
	check(wcr_rsa_verify(NULL, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "RSA verify: NULL key -> ARGS");
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, NULL, 32, sig, sig_len) == WCR_ERR_ARGS, "RSA verify: NULL hash -> ARGS");
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 32, NULL, sig_len) == WCR_ERR_ARGS, "RSA verify: NULL sig -> ARGS");
	check(wcr_rsa_verify(pub, (wcr_hash_alg)99, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "RSA verify: unknown alg -> ARGS");
	check(wcr_rsa_verify(pub, WCR_HASH_SHA256, h256, 31, sig, sig_len) == WCR_ERR_ARGS, "RSA verify: hash length != digest size -> ARGS");

	/* ---------- sign with a public-only key: CRYPTO, buffer wiped ---------- */
	memset(sig2, 0xAA, sizeof(sig2));
	sig2_len = sizeof(sig2);
	check(wcr_rsa_sign(pub, WCR_HASH_SHA256, h256, 32, sig2, &sig2_len) == WCR_ERR_CRYPTO && sig2_len == 0,
		"RSA sign: public-only key -> CRYPTO, *sig_len = 0");
	all_zero = 1;
	for (i = 0; i < sizeof(sig2); i++) if (sig2[i] != 0) all_zero = 0;
	check(all_zero, "RSA sign: on failure the whole signature buffer is wiped");
	ERR_clear_error();

	RSA_free(pub);
	wcr_secure_wipe(sig, sizeof(sig));
	wcr_secure_wipe(sig2, sizeof(sig2));
}

/* Encrypt/decrypt tests: RSA-OAEP with SHA-256 and MGF1-SHA-256. */
static void test_rsa_encrypt_decrypt(RSA* priv) {
	unsigned char msg[512];
	unsigned char ct[1024], ct2[1024];
	unsigned char pt[1024];
	size_t ct_len, ct2_len, pt_len, i;
	size_t n = wcr_rsa_size(priv);
	size_t max_in = n - 2 * 32 - 2;   /* OAEP-SHA256: 384 - 66 = 318 for 3072 bits */
	RSA* pub = RSAPublicKey_dup(priv);
	RSA* empty = NULL;
	int all_zero;

	check(pub != NULL, "RSA enc: public-only copy of the key");
	check(RAND_bytes(msg, sizeof(msg)) == 1, "RSA enc: random test message");

	/* ---------- round trips ---------- */
	ct_len = sizeof(ct);
	check(wcr_rsa_encrypt(pub, msg, 32, ct, &ct_len) == WCR_OK && ct_len == n,
		"RSA enc: 32-byte key encrypted with the public key, ciphertext is wcr_rsa_size bytes");
	pt_len = sizeof(pt);
	check(wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_OK &&
		pt_len == 32 && memcmp(pt, msg, 32) == 0,
		"RSA dec: decrypted with the private key, matches");

	/* OAEP is randomized */
	ct2_len = sizeof(ct2);
	check(wcr_rsa_encrypt(pub, msg, 32, ct2, &ct2_len) == WCR_OK && memcmp(ct, ct2, n) != 0,
		"RSA enc: OAEP is randomized, same message gives a different ciphertext");

	/* largest message that fits */
	ct_len = sizeof(ct);
	pt_len = sizeof(pt);
	check(wcr_rsa_encrypt(pub, msg, max_in, ct, &ct_len) == WCR_OK &&
		wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_OK &&
		pt_len == max_in && memcmp(pt, msg, max_in) == 0,
		"RSA enc/dec: largest message (n - 2*32 - 2 bytes) round trip");

	/* empty message */
	ct_len = sizeof(ct);
	pt_len = sizeof(pt);
	check(wcr_rsa_encrypt(pub, msg, 0, ct, &ct_len) == WCR_OK &&
		wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_OK && pt_len == 0,
		"RSA enc/dec: empty message round trip");

	/* buffers of exactly n bytes are enough */
	ct_len = n;
	pt_len = n;
	check(wcr_rsa_encrypt(pub, msg, 32, ct, &ct_len) == WCR_OK &&
		wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_OK && pt_len == 32,
		"RSA enc/dec: buffers of exactly wcr_rsa_size bytes are enough");

	/* ---------- encrypt: argument checks ---------- */
	ct_len = sizeof(ct);
	check(wcr_rsa_encrypt(NULL, msg, 32, ct, &ct_len) == WCR_ERR_ARGS, "RSA enc: NULL key -> ARGS");
	check(wcr_rsa_encrypt(pub, NULL, 32, ct, &ct_len) == WCR_ERR_ARGS, "RSA enc: NULL input -> ARGS");
	check(wcr_rsa_encrypt(pub, msg, 32, NULL, &ct_len) == WCR_ERR_ARGS, "RSA enc: NULL output -> ARGS");
	check(wcr_rsa_encrypt(pub, msg, 32, ct, NULL) == WCR_ERR_ARGS, "RSA enc: NULL out_len -> ARGS");
	check(wcr_rsa_encrypt(pub, msg, max_in + 1, ct, &ct_len) == WCR_ERR_ARGS,
		"RSA enc: message one byte too long -> ARGS");
	memset(ct, 0xAA, sizeof(ct));
	ct_len = n - 1;
	check(wcr_rsa_encrypt(pub, msg, 32, ct, &ct_len) == WCR_ERR_ARGS && ct_len == n - 1 && ct[0] == 0xAA,
		"RSA enc: output buffer too small -> ARGS, buffer untouched");
	empty = RSA_new();
	ct_len = sizeof(ct);
	check(empty && wcr_rsa_encrypt(empty, msg, 32, ct, &ct_len) == WCR_ERR_ARGS,
		"RSA enc: empty RSA_new() key -> ARGS");

	/* fresh ciphertext for the decrypt tests */
	ct_len = sizeof(ct);
	check(wcr_rsa_encrypt(pub, msg, 32, ct, &ct_len) == WCR_OK, "RSA dec: fresh ciphertext for the tamper tests");

	/* ---------- decrypt: argument checks ---------- */
	pt_len = sizeof(pt);
	check(wcr_rsa_decrypt(NULL, ct, ct_len, pt, &pt_len) == WCR_ERR_ARGS, "RSA dec: NULL key -> ARGS");
	check(wcr_rsa_decrypt(priv, NULL, ct_len, pt, &pt_len) == WCR_ERR_ARGS, "RSA dec: NULL input -> ARGS");
	check(wcr_rsa_decrypt(priv, ct, ct_len, NULL, &pt_len) == WCR_ERR_ARGS, "RSA dec: NULL output -> ARGS");
	check(wcr_rsa_decrypt(priv, ct, ct_len, pt, NULL) == WCR_ERR_ARGS, "RSA dec: NULL out_len -> ARGS");
	memset(pt, 0xAA, sizeof(pt));
	pt_len = n - 1;
	check(wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_ERR_ARGS && pt_len == n - 1 && pt[0] == 0xAA,
		"RSA dec: output buffer smaller than wcr_rsa_size -> ARGS, buffer untouched");
	pt_len = sizeof(pt);
	check(empty && wcr_rsa_decrypt(empty, ct, ct_len, pt, &pt_len) == WCR_ERR_ARGS,
		"RSA dec: empty RSA_new() key -> ARGS");
	RSA_free(empty);

	/* ---------- decrypt: tampering and wrong keys -> AUTH ---------- */
	pt_len = sizeof(pt);
	check(wcr_rsa_decrypt(priv, ct, ct_len - 1, pt, &pt_len) == WCR_ERR_AUTH, "RSA dec: ciphertext one byte short -> AUTH");
	pt_len = sizeof(pt);
	check(wcr_rsa_decrypt(priv, ct, ct_len + 1, pt, &pt_len) == WCR_ERR_AUTH, "RSA dec: ciphertext one byte long -> AUTH");

	ct[ct_len / 2] ^= 0x01;
	memset(pt, 0xAA, sizeof(pt));
	pt_len = sizeof(pt);
	check(wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_ERR_AUTH && pt_len == 0,
		"RSA dec: one bit flipped in the ciphertext -> AUTH, *out_len = 0");
	all_zero = 1;
	for (i = 0; i < sizeof(pt); i++) if (pt[i] != 0) all_zero = 0;
	check(all_zero, "RSA dec: on failure the whole output buffer is wiped");
	ct[ct_len / 2] ^= 0x01;

	/* with the bit restored, the ciphertext decrypts again */
	pt_len = sizeof(pt);
	check(wcr_rsa_decrypt(priv, ct, ct_len, pt, &pt_len) == WCR_OK && pt_len == 32 && memcmp(pt, msg, 32) == 0,
		"RSA dec: original ciphertext still decrypts after the tamper test");

	pt_len = sizeof(pt);
	check(pub && wcr_rsa_decrypt(pub, ct, ct_len, pt, &pt_len) == WCR_ERR_AUTH && pt_len == 0,
		"RSA dec: public-only key cannot decrypt -> AUTH");
	ERR_clear_error();

	RSA_free(pub);
	wcr_secure_wipe(msg, sizeof(msg));
	wcr_secure_wipe(pt, sizeof(pt));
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
	{
		char long_pw[1026];   /* PEM_read_* truncates at 1024: such a key could never be loaded */
		memset(long_pw, 'a', sizeof(long_pw) - 1);
		long_pw[sizeof(long_pw) - 1] = '\0';
		check(wcr_rsa_create(RSA_DIR, "wrap", long_pw, 3072, &other) == WCR_ERR_ARGS && other == NULL,
			"RSA create: password longer than 1024 -> ARGS");
	}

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

	/* ---------- size, sign, verify ---------- */
	if (second) {
		test_rsa_sign_verify(second);
		test_rsa_encrypt_decrypt(second);
	}
	else {
		check(0, "RSA sign/verify/encrypt/decrypt: no key loaded, tests skipped");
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
