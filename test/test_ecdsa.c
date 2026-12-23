/* wrapcrypt smoke test: ECDSA size / sign / verify on P-256, P-384 and P-521. */
#include "test_util.h"

#include <wrapcrypt/ec.h>
#include <wrapcrypt/ecdsa.h>
#include <wrapcrypt/hash.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>

#define SIG_CAP 256

/* Copy of key holding only the public point. */
static EC_KEY* ecdsa_public_only(const EC_KEY* key) {
	EC_KEY* pub = EC_KEY_new();
	if (!pub) return NULL;
	if (EC_KEY_set_group(pub, EC_KEY_get0_group(key)) != 1 ||
		EC_KEY_set_public_key(pub, EC_KEY_get0_public_key(key)) != 1) {
		EC_KEY_free(pub);
		return NULL;
	}
	return pub;
}

static void check_curve(int ok, const char* curve, const char* what) {
	char line[160];
	snprintf(line, sizeof(line), "ECDSA %s: %s", curve, what);
	check(ok, line);
}

/* Round trips on one curve, cross-checked against the legacy OpenSSL ECDSA API. */
static void test_ecdsa_curve(int nid, const char* curve, size_t der_max,
	wcr_hash_alg alg, const unsigned char* hash) {
	EC_KEY* key = NULL;
	EC_KEY* pub = NULL;
	unsigned char sig[SIG_CAP];
	unsigned int ref_len = 0;
	size_t sig_len = 0;
	size_t h_len = wcr_hash_size(alg);
	size_t max_size;
	int i, ok = 1;

	check_curve(wcr_ec_generate(nid, &key) == WCR_OK && key != NULL, curve, "key generated");
	if (!key) return;
	pub = ecdsa_public_only(key);
	check_curve(pub != NULL, curve, "public-only copy of the key");
	if (!pub) {
		wcr_ec_free(&key);
		return;
	}

	/* an upper bound: OpenSSL 1.1.1 gives 141 for P-521, where the real maximum is 139 */
	max_size = wcr_ecdsa_size(key);
	ok = max_size >= der_max && max_size <= der_max + 2 && wcr_ecdsa_size(pub) == max_size;
	check_curve(ok, curve, "size covers the longest DER signature");
	if (!ok) goto cleanup;

	/* the DER length varies, so repeat; capacity is exactly wcr_ecdsa_size */
	for (i = 0; i < 100; i++) {
		sig_len = max_size;
		if (wcr_ecdsa_sign(key, alg, hash, h_len, sig, &sig_len) != WCR_OK ||
			sig_len == 0 || sig_len > der_max ||
			wcr_ecdsa_verify(pub, alg, hash, h_len, sig, sig_len) != WCR_OK) ok = 0;
	}
	check_curve(ok, curve, "100 sign + verify round trips, length within the DER maximum");

	check_curve(ECDSA_verify(0, hash, (int)h_len, sig, (int)sig_len, pub) == 1,
		curve, "our signature verifies with OpenSSL ECDSA_verify");
	check_curve(ECDSA_sign(0, hash, (int)h_len, sig, &ref_len, key) == 1 &&
		wcr_ecdsa_verify(pub, alg, hash, h_len, sig, ref_len) == WCR_OK,
		curve, "OpenSSL ECDSA_sign signature verifies with wcr_ecdsa_verify");

cleanup:
	ERR_clear_error();
	EC_KEY_free(pub);
	wcr_ec_free(&key);
}

void test_ecdsa(void) {
	static const unsigned char msg[] = "mesaj de semnat";
	unsigned char h256[32], h384[48], h512[64];
	unsigned char sig[SIG_CAP], sig2[SIG_CAP];
	size_t sig_len = 0, sig2_len = 0, max_size, i;
	EC_KEY* key = NULL;
	EC_KEY* other = NULL;
	EC_KEY* pub = NULL;
	EC_KEY* empty = NULL;
	EC_KEY* no_pub = NULL;
	int ok;

	printf("\n== ECDSA ==\n");

	ok = wcr_hash(WCR_HASH_SHA256, msg, sizeof(msg) - 1, h256) == WCR_OK &&
		wcr_hash(WCR_HASH_SHA384, msg, sizeof(msg) - 1, h384) == WCR_OK &&
		wcr_hash(WCR_HASH_SHA512, msg, sizeof(msg) - 1, h512) == WCR_OK;
	check(ok, "ECDSA: hashes of the test message computed");
	if (!ok) return;

	/* ---------- all allowed curves ---------- */
	test_ecdsa_curve(NID_X9_62_prime256v1, "P-256", 72, WCR_HASH_SHA256, h256);
	test_ecdsa_curve(NID_secp384r1, "P-384", 104, WCR_HASH_SHA384, h384);
	test_ecdsa_curve(NID_secp521r1, "P-521", 139, WCR_HASH_SHA512, h512);

	/* ---------- keys for the error tests ---------- */
	ok = wcr_ec_generate(NID_X9_62_prime256v1, &key) == WCR_OK &&
		wcr_ec_generate(NID_X9_62_prime256v1, &other) == WCR_OK;
	if (ok) pub = ecdsa_public_only(key);
	empty = EC_KEY_new();
	no_pub = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
	ok = ok && pub && empty && no_pub;
	check(ok, "ECDSA: keys for the error tests");
	if (!ok) goto cleanup;
	max_size = wcr_ecdsa_size(key);

	/* ---------- size ---------- */
	check(wcr_ecdsa_size(NULL) == 0, "ECDSA size: NULL -> 0");
	check(wcr_ecdsa_size(empty) == 0, "ECDSA size: empty EC_KEY_new() key -> 0");

	/* ---------- sign: argument checks ---------- */
	sig_len = sizeof(sig);
	check(wcr_ecdsa_sign(NULL, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "ECDSA sign: NULL key -> ARGS");
	check(wcr_ecdsa_sign(key, WCR_HASH_SHA256, NULL, 32, sig, &sig_len) == WCR_ERR_ARGS, "ECDSA sign: NULL hash -> ARGS");
	check(wcr_ecdsa_sign(key, WCR_HASH_SHA256, h256, 32, NULL, &sig_len) == WCR_ERR_ARGS, "ECDSA sign: NULL sig -> ARGS");
	check(wcr_ecdsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, NULL) == WCR_ERR_ARGS, "ECDSA sign: NULL sig_len -> ARGS");
	check(wcr_ecdsa_sign(key, (wcr_hash_alg)99, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "ECDSA sign: unknown alg -> ARGS");
	check(wcr_ecdsa_sign(key, WCR_HASH_SHA256, h256, 31, sig, &sig_len) == WCR_ERR_ARGS, "ECDSA sign: hash length != digest size -> ARGS");
	check(wcr_ecdsa_sign(empty, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "ECDSA sign: empty key -> ARGS");

	memset(sig, 0xAA, sizeof(sig));
	sig_len = max_size - 1;
	check(wcr_ecdsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS &&
		sig_len == max_size - 1 && sig[0] == 0xAA,
		"ECDSA sign: buffer smaller than wcr_ecdsa_size -> ARGS, buffer untouched");

	/* ---------- sign with a public-only key: CRYPTO, buffer wiped ---------- */
	memset(sig, 0xAA, sizeof(sig));
	sig_len = sizeof(sig);
	check(wcr_ecdsa_sign(pub, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_CRYPTO && sig_len == 0,
		"ECDSA sign: public-only key -> CRYPTO, *sig_len = 0");
	ok = 1;
	for (i = 0; i < sizeof(sig); i++) if (sig[i] != 0) ok = 0;
	check(ok, "ECDSA sign: on failure the whole signature buffer is wiped");

	/* ---------- randomized signatures ---------- */
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	check(wcr_ecdsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_OK &&
		wcr_ecdsa_sign(key, WCR_HASH_SHA256, h256, 32, sig2, &sig2_len) == WCR_OK &&
		(sig_len != sig2_len || memcmp(sig, sig2, sig_len) != 0),
		"ECDSA sign: two signatures of the same hash differ");
	check(wcr_ecdsa_verify(key, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_OK,
		"ECDSA verify: valid signature with the private key -> OK");

	/* ---------- verify: argument checks ---------- */
	check(wcr_ecdsa_verify(NULL, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "ECDSA verify: NULL key -> ARGS");
	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, NULL, 32, sig, sig_len) == WCR_ERR_ARGS, "ECDSA verify: NULL hash -> ARGS");
	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, NULL, sig_len) == WCR_ERR_ARGS, "ECDSA verify: NULL sig -> ARGS");
	check(wcr_ecdsa_verify(pub, (wcr_hash_alg)99, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "ECDSA verify: unknown alg -> ARGS");
	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 31, sig, sig_len) == WCR_ERR_ARGS, "ECDSA verify: hash length != digest size -> ARGS");
	check(wcr_ecdsa_verify(empty, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "ECDSA verify: empty key -> ARGS");
	check(wcr_ecdsa_verify(no_pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "ECDSA verify: curve set but no public key -> ARGS");

	/* ---------- verify: bad signatures -> AUTH ---------- */
	h256[5] ^= 0x01;
	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "ECDSA verify: different hash -> AUTH");
	h256[5] ^= 0x01;
	check(wcr_ecdsa_verify(other, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "ECDSA verify: another key -> AUTH");

	/* flips one bit in every byte: covers the DER structure as well as r and s */
	ok = 1;
	for (i = 0; i < sig_len; i++) {
		sig[i] ^= 0x01;
		if (wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) != WCR_ERR_AUTH) ok = 0;
		sig[i] ^= 0x01;
	}
	check(ok, "ECDSA verify: one bit flipped in any byte (DER header, r, s) -> AUTH");

	ok = 1;
	for (i = 0; i < sig_len; i++)
		if (wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, i) != WCR_ERR_AUTH) ok = 0;
	check(ok, "ECDSA verify: signature truncated to any length, 0 included -> AUTH");

	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, max_size + 1) == WCR_ERR_AUTH,
		"ECDSA verify: longer than wcr_ecdsa_size -> AUTH");

	memset(sig2, 0, sizeof(sig2));
	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig2, max_size) == WCR_ERR_AUTH,
		"ECDSA verify: all-zero buffer -> AUTH");
	{
		/* SEQUENCE { INTEGER 0, INTEGER 0 }: r = s = 0 must never be accepted */
		static const unsigned char zero_rs[] = { 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00 };
		check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, zero_rs, sizeof(zero_rs)) == WCR_ERR_AUTH,
			"ECDSA verify: r = s = 0 -> AUTH");
	}

	check(wcr_ecdsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_OK,
		"ECDSA verify: the original signature still verifies");

cleanup:
	ERR_clear_error();
	EC_KEY_free(no_pub);
	EC_KEY_free(empty);
	EC_KEY_free(pub);
	wcr_ec_free(&other);
	wcr_ec_free(&key);
}
