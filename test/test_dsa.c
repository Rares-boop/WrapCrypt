/* wrapcrypt smoke test: legacy DSA size / sign / verify. */
#include "test_util.h"

#include <wrapcrypt/legacy/dsa.h>
#include <wrapcrypt/hash.h>
#include <openssl/bn.h>
#include <openssl/dsa.h>
#include <openssl/err.h>

#define SIG_CAP 256

/* Copy of key holding only the parameters and the public value. */
static DSA* dsa_public_only(const DSA* key) {
	const BIGNUM* y = NULL;
	BIGNUM* y_copy = NULL;
	DSA* pub = DSAparams_dup((DSA*)key);
	DSA_get0_key(key, &y, NULL);
	y_copy = y ? BN_dup(y) : NULL;
	if (!pub || !y_copy || DSA_set0_key(pub, y_copy, NULL) != 1) {
		BN_free(y_copy);
		DSA_free(pub);
		return NULL;
	}
	return pub;
}

/* Sign + verify with one hash, cross-checked in both directions with the OpenSSL DSA API. */
static int dsa_round_trip(DSA* key, DSA* pub, wcr_hash_alg alg, const unsigned char* hash) {
	unsigned char sig[SIG_CAP];
	unsigned int ref_len = 0;
	size_t h_len = wcr_hash_size(alg);
	size_t sig_len = sizeof(sig);
	return wcr_dsa_sign(key, alg, hash, h_len, sig, &sig_len) == WCR_OK &&
		wcr_dsa_verify(pub, alg, hash, h_len, sig, sig_len) == WCR_OK &&
		DSA_verify(0, hash, (int)h_len, sig, (int)sig_len, pub) == 1 &&
		DSA_sign(0, hash, (int)h_len, sig, &ref_len, key) == 1 &&
		wcr_dsa_verify(pub, alg, hash, h_len, sig, ref_len) == WCR_OK;
}

void test_dsa(void) {
	static const unsigned char msg[] = "mesaj de semnat";
	/* SEQUENCE { INTEGER 0, INTEGER 0 } */
	static const unsigned char zero_rs[] = { 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00 };
	unsigned char h1[20], h256[32], h384[48], h512[64];
	unsigned char sig[SIG_CAP], sig2[SIG_CAP];
	size_t sig_len = 0, sig2_len = 0, max_size, i;
	DSA* key = NULL;
	DSA* params = NULL;   /* p, q, g only */
	DSA* other = NULL;
	DSA* pub = NULL;
	DSA* empty = NULL;
	int ok;

	printf("\n== DSA (legacy) ==\n");

	ok = wcr_hash(WCR_HASH_SHA1, msg, sizeof(msg) - 1, h1) == WCR_OK &&
		wcr_hash(WCR_HASH_SHA256, msg, sizeof(msg) - 1, h256) == WCR_OK &&
		wcr_hash(WCR_HASH_SHA384, msg, sizeof(msg) - 1, h384) == WCR_OK &&
		wcr_hash(WCR_HASH_SHA512, msg, sizeof(msg) - 1, h512) == WCR_OK;
	check(ok, "DSA: hashes of the test message computed");
	if (!ok) return;

	/* 2048-bit p, 256-bit q; can take a few seconds */
	key = DSA_new();
	empty = DSA_new();
	ok = key && empty &&
		DSA_generate_parameters_ex(key, 2048, NULL, 0, NULL, NULL, NULL) == 1 &&
		(params = DSAparams_dup(key)) != NULL &&
		(other = DSAparams_dup(key)) != NULL &&
		DSA_generate_key(key) == 1 &&
		DSA_generate_key(other) == 1 &&
		(pub = dsa_public_only(key)) != NULL;
	check(ok, "DSA: 2048-bit test keys generated");
	if (!ok) goto cleanup;
	max_size = wcr_dsa_size(key);

	/* ---------- size ---------- */
	check(wcr_dsa_size(NULL) == 0, "DSA size: NULL -> 0");
	check(wcr_dsa_size(empty) == 0, "DSA size: empty DSA_new() key -> 0");
	check(max_size >= 72 && max_size <= 74 && wcr_dsa_size(pub) == max_size,
		"DSA size: covers the longest DER signature for a 256-bit q");

	/* ---------- round trips ---------- */
	check(dsa_round_trip(key, pub, WCR_HASH_SHA1, h1), "DSA: SHA-1 round trip, matches OpenSSL both ways");
	check(dsa_round_trip(key, pub, WCR_HASH_SHA256, h256), "DSA: SHA-256 round trip, matches OpenSSL both ways");
	check(dsa_round_trip(key, pub, WCR_HASH_SHA384, h384), "DSA: SHA-384 round trip, matches OpenSSL both ways");
	check(dsa_round_trip(key, pub, WCR_HASH_SHA512, h512), "DSA: SHA-512 round trip, matches OpenSSL both ways");

	/* the DER length varies, so repeat; capacity is exactly wcr_dsa_size */
	ok = 1;
	for (i = 0; i < 100; i++) {
		sig_len = max_size;
		if (wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, &sig_len) != WCR_OK ||
			sig_len == 0 || sig_len > max_size ||
			wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) != WCR_OK) ok = 0;
	}
	check(ok, "DSA: 100 sign + verify round trips with a buffer of exactly wcr_dsa_size");

	/* ---------- sign: argument checks ---------- */
	sig_len = sizeof(sig);
	check(wcr_dsa_sign(NULL, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "DSA sign: NULL key -> ARGS");
	check(wcr_dsa_sign(key, WCR_HASH_SHA256, NULL, 32, sig, &sig_len) == WCR_ERR_ARGS, "DSA sign: NULL hash -> ARGS");
	check(wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 32, NULL, &sig_len) == WCR_ERR_ARGS, "DSA sign: NULL sig -> ARGS");
	check(wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, NULL) == WCR_ERR_ARGS, "DSA sign: NULL sig_len -> ARGS");
	check(wcr_dsa_sign(key, (wcr_hash_alg)99, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "DSA sign: unknown alg -> ARGS");
	check(wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 31, sig, &sig_len) == WCR_ERR_ARGS, "DSA sign: hash length != digest size -> ARGS");
	check(wcr_dsa_sign(empty, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS, "DSA sign: empty key -> ARGS");

	memset(sig, 0xAA, sizeof(sig));
	sig_len = max_size - 1;
	check(wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_ARGS &&
		sig_len == max_size - 1 && sig[0] == 0xAA,
		"DSA sign: buffer smaller than wcr_dsa_size -> ARGS, buffer untouched");

	/* ---------- sign without a private key: CRYPTO, buffer wiped ---------- */
	memset(sig, 0xAA, sizeof(sig));
	sig_len = sizeof(sig);
	check(wcr_dsa_sign(pub, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_ERR_CRYPTO && sig_len == 0,
		"DSA sign: public-only key -> CRYPTO, *sig_len = 0");
	ok = 1;
	for (i = 0; i < sizeof(sig); i++) if (sig[i] != 0) ok = 0;
	check(ok, "DSA sign: on failure the whole signature buffer is wiped");

	/* ---------- randomized signatures ---------- */
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	check(wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 32, sig, &sig_len) == WCR_OK &&
		wcr_dsa_sign(key, WCR_HASH_SHA256, h256, 32, sig2, &sig2_len) == WCR_OK &&
		(sig_len != sig2_len || memcmp(sig, sig2, sig_len) != 0),
		"DSA sign: two signatures of the same hash differ");

	/* ---------- verify: argument checks ---------- */
	check(wcr_dsa_verify(NULL, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "DSA verify: NULL key -> ARGS");
	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, NULL, 32, sig, sig_len) == WCR_ERR_ARGS, "DSA verify: NULL hash -> ARGS");
	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, NULL, sig_len) == WCR_ERR_ARGS, "DSA verify: NULL sig -> ARGS");
	check(wcr_dsa_verify(pub, (wcr_hash_alg)99, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "DSA verify: unknown alg -> ARGS");
	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 31, sig, sig_len) == WCR_ERR_ARGS, "DSA verify: hash length != digest size -> ARGS");
	check(wcr_dsa_verify(empty, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "DSA verify: empty key -> ARGS");
	check(wcr_dsa_verify(params, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_ARGS, "DSA verify: parameters but no public key -> ARGS");

	/* ---------- verify: bad signatures -> AUTH ---------- */
	h256[5] ^= 0x01;
	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "DSA verify: different hash -> AUTH");
	h256[5] ^= 0x01;
	check(wcr_dsa_verify(other, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_ERR_AUTH, "DSA verify: another key -> AUTH");

	/* flips one bit in every byte: covers the DER structure as well as r and s */
	ok = 1;
	for (i = 0; i < sig_len; i++) {
		sig[i] ^= 0x01;
		if (wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) != WCR_ERR_AUTH) ok = 0;
		sig[i] ^= 0x01;
	}
	check(ok, "DSA verify: one bit flipped in any byte (DER header, r, s) -> AUTH");

	ok = 1;
	for (i = 0; i < sig_len; i++)
		if (wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, i) != WCR_ERR_AUTH) ok = 0;
	check(ok, "DSA verify: signature truncated to any length, 0 included -> AUTH");

	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, max_size + 1) == WCR_ERR_AUTH,
		"DSA verify: longer than wcr_dsa_size -> AUTH");
	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, zero_rs, sizeof(zero_rs)) == WCR_ERR_AUTH,
		"DSA verify: r = s = 0 -> AUTH");
	check(wcr_dsa_verify(pub, WCR_HASH_SHA256, h256, 32, sig, sig_len) == WCR_OK,
		"DSA verify: the original signature still verifies");

cleanup:
	ERR_clear_error();
	DSA_free(empty);
	DSA_free(pub);
	DSA_free(other);
	DSA_free(params);
	DSA_free(key);
}
