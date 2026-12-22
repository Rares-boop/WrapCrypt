/* wrapcrypt smoke test: EC public key export / import and ECDH key derivation. */
#include "test_util.h"

#include <wrapcrypt/ec.h>
#include <wrapcrypt/ecdh.h>
#include <wrapcrypt/hash.h>
#include <wrapcrypt/kdf.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>

static const unsigned char SALT[] = "wrapcrypt test salt";
static const unsigned char INFO[] = "enc";
#define SALT_LEN (sizeof(SALT) - 1)
#define INFO_LEN (sizeof(INFO) - 1)

static void check_curve(int ok, const char* curve, const char* what) {
	char line[160];
	snprintf(line, sizeof(line), "ECDH %s: %s", curve, what);
	check(ok, line);
}

/* import must fail with FORMAT and leave *out NULL */
static int import_rejected(int nid, const unsigned char* in, size_t len) {
	EC_KEY* k = (EC_KEY*)1;
	return wcr_ec_import_public(nid, in, len, &k) == WCR_ERR_FORMAT && k == NULL;
}

/* Full exchange on one curve: A and B only see each other's exported bytes. */
static void test_ecdh_curve(int nid, int other_nid, const char* curve, size_t pub_len, wcr_hash_alg alg) {
	EC_KEY* a = NULL, * b = NULL, * a_pub = NULL, * b_pub = NULL;
	unsigned char buf_a[WCR_EC_PUBLIC_MAX_LEN + 1], buf_b[WCR_EC_PUBLIC_MAX_LEN];
	unsigned char bad[WCR_EC_PUBLIC_MAX_LEN];
	unsigned char k1[64], k2[64], ref[64], secret[66];
	size_t la = WCR_EC_PUBLIC_MAX_LEN, lb = sizeof(buf_b), n, i;
	size_t s_len = (pub_len - 1) / 2;
	int ok;

	ok = wcr_ec_generate(nid, &a) == WCR_OK && wcr_ec_generate(nid, &b) == WCR_OK;
	check_curve(ok, curve, "two keypairs generated");
	if (!ok) goto cleanup;

	/* ---------- export / import ---------- */
	ok = wcr_ec_export_public(a, buf_a, &la) == WCR_OK && la == pub_len && buf_a[0] == 0x04 &&
		wcr_ec_export_public(b, buf_b, &lb) == WCR_OK && lb == pub_len;
	check_curve(ok, curve, "public keys exported, 04 || x || y");
	if (!ok) goto cleanup;
	ok = wcr_ec_import_public(nid, buf_a, la, &a_pub) == WCR_OK && a_pub &&
		wcr_ec_import_public(nid, buf_b, lb, &b_pub) == WCR_OK && b_pub;
	check_curve(ok, curve, "public keys imported");
	if (!ok) goto cleanup;
	check_curve(EC_KEY_get0_private_key(a_pub) == NULL &&
		EC_POINT_cmp(EC_KEY_get0_group(a), EC_KEY_get0_public_key(a), EC_KEY_get0_public_key(a_pub), NULL) == 0,
		curve, "imported key is the same point, without a private part");

	n = pub_len;
	check_curve(wcr_ec_export_public(a_pub, bad, &n) == WCR_OK && n == pub_len && memcmp(bad, buf_a, pub_len) == 0,
		curve, "public-only key exports to the same bytes, exact buffer");
	n = pub_len - 1;
	bad[0] = 0xAA;
	check_curve(wcr_ec_export_public(a, bad, &n) == WCR_ERR_ARGS && n == pub_len - 1 && bad[0] == 0xAA,
		curve, "export: buffer too small -> ARGS, buffer untouched");

	ok = 1;
	for (i = 0; i < la; i++) {
		buf_a[i] ^= 0x01;
		if (!import_rejected(nid, buf_a, la)) ok = 0;
		buf_a[i] ^= 0x01;
	}
	check_curve(ok, curve, "import: one bit flipped in any byte -> FORMAT");
	ok = 1;
	for (i = 1; i < la; i++) if (!import_rejected(nid, buf_a, i)) ok = 0;
	buf_a[la] = 0;
	if (!import_rejected(nid, buf_a, la + 1)) ok = 0;
	check_curve(ok, curve, "import: truncated or too long -> FORMAT");
	check_curve(import_rejected(other_nid, buf_a, la), curve, "import: point of another curve -> FORMAT");
	n = EC_POINT_point2oct(EC_KEY_get0_group(a), EC_KEY_get0_public_key(a),
		POINT_CONVERSION_COMPRESSED, bad, sizeof(bad), NULL);
	check_curve(n > 0 && import_rejected(nid, bad, n), curve, "import: compressed point -> FORMAT");
	bad[0] = 0x00;
	check_curve(import_rejected(nid, bad, 1), curve, "import: point at infinity -> FORMAT");

	/* ---------- derive ---------- */
	check_curve(wcr_ecdh_derive(a, b_pub, alg, SALT, SALT_LEN, INFO, INFO_LEN, k1, sizeof(k1)) == WCR_OK &&
		wcr_ecdh_derive(b, a_pub, alg, SALT, SALT_LEN, INFO, INFO_LEN, k2, sizeof(k2)) == WCR_OK &&
		memcmp(k1, k2, sizeof(k1)) == 0,
		curve, "both sides derive the same key");
	check_curve(ECDH_compute_key(secret, s_len, EC_KEY_get0_public_key(b), a, NULL) == (int)s_len &&
		wcr_hkdf(alg, SALT, SALT_LEN, secret, s_len, INFO, INFO_LEN, ref, sizeof(ref)) == WCR_OK &&
		memcmp(k1, ref, sizeof(k1)) == 0,
		curve, "matches ECDH_compute_key + HKDF over the full-length secret");

cleanup:
	ERR_clear_error();
	wcr_secure_wipe(secret, sizeof(secret));
	wcr_ec_free(&a_pub);
	wcr_ec_free(&b_pub);
	wcr_ec_free(&a);
	wcr_ec_free(&b);
}

/* RFC 5903, section 8.1 (P-256): known private keys and shared secret. */
static void test_ecdh_rfc5903(void) {
	static const char* I = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
	static const char* R = "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53";
	static const char* Z = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";
	EC_KEY* k[2] = { NULL, NULL };
	BIGNUM* d = NULL;
	EC_POINT* q = NULL;
	unsigned char z[32], key[32], ref[32];
	int i, ok = 1;

	for (i = 0; i < 2 && ok; i++) {
		k[i] = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
		ok = k[i] && BN_hex2bn(&d, i == 0 ? I : R) > 0 &&
			(q = EC_POINT_new(EC_KEY_get0_group(k[i]))) != NULL &&
			EC_POINT_mul(EC_KEY_get0_group(k[i]), q, d, NULL, NULL, NULL) == 1 &&
			EC_KEY_set_private_key(k[i], d) == 1 &&
			EC_KEY_set_public_key(k[i], q) == 1;
		EC_POINT_free(q);
		q = NULL;
	}
	ok = ok && from_hex(Z, z, sizeof(z)) == sizeof(z) &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, z, sizeof(z), NULL, 0, ref, sizeof(ref)) == WCR_OK &&
		wcr_ecdh_derive(k[0], k[1], WCR_HASH_SHA256, NULL, 0, NULL, 0, key, sizeof(key)) == WCR_OK &&
		memcmp(key, ref, sizeof(key)) == 0;
	check(ok, "ECDH: RFC 5903 P-256 vector (no salt, no info)");
	BN_clear_free(d);
	EC_KEY_free(k[0]);
	EC_KEY_free(k[1]);
}

void test_ecdh(void) {
	EC_KEY* a = NULL, * b = NULL, * c = NULL, * p384 = NULL, * a_pub = NULL, * empty = NULL, * no_pub = NULL;
	EC_KEY* tmp = NULL;
	unsigned char buf[WCR_EC_PUBLIC_MAX_LEN];
	unsigned char k1[32], k2[32], out[32];
	size_t len = sizeof(buf);
	int ok;

	printf("\n== ECDH ==\n");

	test_ecdh_curve(NID_X9_62_prime256v1, NID_secp384r1, "P-256", 65, WCR_HASH_SHA256);
	test_ecdh_curve(NID_secp384r1, NID_secp521r1, "P-384", 97, WCR_HASH_SHA384);
	test_ecdh_curve(NID_secp521r1, NID_X9_62_prime256v1, "P-521", 133, WCR_HASH_SHA512);
	test_ecdh_rfc5903();

	empty = EC_KEY_new();
	no_pub = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
	ok = empty && no_pub &&
		wcr_ec_generate(NID_X9_62_prime256v1, &a) == WCR_OK &&
		wcr_ec_generate(NID_X9_62_prime256v1, &b) == WCR_OK &&
		wcr_ec_generate(NID_X9_62_prime256v1, &c) == WCR_OK &&
		wcr_ec_generate(NID_secp384r1, &p384) == WCR_OK &&
		wcr_ec_export_public(a, buf, &len) == WCR_OK &&
		wcr_ec_import_public(NID_X9_62_prime256v1, buf, len, &a_pub) == WCR_OK;
	check(ok, "ECDH: keys for the error tests");
	if (!ok) goto cleanup;

	/* ---------- export / import: argument checks ---------- */
	len = sizeof(buf);
	check(wcr_ec_export_public(NULL, buf, &len) == WCR_ERR_ARGS, "EC export: NULL key -> ARGS");
	check(wcr_ec_export_public(a, NULL, &len) == WCR_ERR_ARGS, "EC export: NULL out -> ARGS");
	check(wcr_ec_export_public(a, buf, NULL) == WCR_ERR_ARGS, "EC export: NULL out_len -> ARGS");
	check(wcr_ec_export_public(empty, buf, &len) == WCR_ERR_ARGS, "EC export: empty key -> ARGS");
	check(wcr_ec_export_public(no_pub, buf, &len) == WCR_ERR_ARGS, "EC export: no public key -> ARGS");
	tmp = (EC_KEY*)1;
	check(wcr_ec_import_public(NID_secp256k1, buf, 65, &tmp) == WCR_ERR_ARGS && tmp == NULL,
		"EC import: curve not allowed -> ARGS, *out = NULL");
	check(wcr_ec_import_public(NID_X9_62_prime256v1, NULL, 65, &tmp) == WCR_ERR_ARGS, "EC import: NULL input -> ARGS");
	check(wcr_ec_import_public(NID_X9_62_prime256v1, buf, 0, &tmp) == WCR_ERR_ARGS, "EC import: empty input -> ARGS");
	check(wcr_ec_import_public(NID_X9_62_prime256v1, buf, 65, NULL) == WCR_ERR_ARGS, "EC import: NULL out -> ARGS");

	/* ---------- derive: every input changes the key ---------- */
	ok = wcr_ecdh_derive(a, b, WCR_HASH_SHA256, SALT, SALT_LEN, INFO, INFO_LEN, k1, 32) == WCR_OK;
	check(ok && wcr_ecdh_derive(a, b, WCR_HASH_SHA256, SALT, SALT_LEN, (const unsigned char*)"mac", 3, k2, 32) == WCR_OK &&
		memcmp(k1, k2, 32) != 0, "ECDH derive: different info -> different key");
	check(ok && wcr_ecdh_derive(a, b, WCR_HASH_SHA256, SALT, SALT_LEN - 1, INFO, INFO_LEN, k2, 32) == WCR_OK &&
		memcmp(k1, k2, 32) != 0, "ECDH derive: different salt -> different key");
	check(ok && wcr_ecdh_derive(a, c, WCR_HASH_SHA256, SALT, SALT_LEN, INFO, INFO_LEN, k2, 32) == WCR_OK &&
		memcmp(k1, k2, 32) != 0, "ECDH derive: different peer -> different key");

	/* ---------- derive: errors, output untouched on ARGS / FORMAT ---------- */
	memset(out, 0xAA, sizeof(out));
	check(wcr_ecdh_derive(NULL, b, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: NULL key -> ARGS");
	check(wcr_ecdh_derive(a, NULL, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: NULL peer -> ARGS");
	check(wcr_ecdh_derive(a, b, WCR_HASH_SHA256, NULL, 0, NULL, 0, NULL, 32) == WCR_ERR_ARGS, "ECDH derive: NULL out -> ARGS");
	check(wcr_ecdh_derive(a, b, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 0) == WCR_ERR_ARGS, "ECDH derive: out_len 0 -> ARGS");
	check(wcr_ecdh_derive(a, b, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 255 * 32 + 1) == WCR_ERR_ARGS, "ECDH derive: out_len above the HKDF limit -> ARGS");
	check(wcr_ecdh_derive(a, b, (wcr_hash_alg)99, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: unknown alg -> ARGS");
	check(wcr_ecdh_derive(a, b, WCR_HASH_SHA256, NULL, 5, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: NULL salt with a length -> ARGS");
	check(wcr_ecdh_derive(a, b, WCR_HASH_SHA256, NULL, 0, NULL, 5, out, 32) == WCR_ERR_ARGS, "ECDH derive: NULL info with a length -> ARGS");
	check(wcr_ecdh_derive(a_pub, b, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: our key has no private part -> ARGS");
	check(wcr_ecdh_derive(a, p384, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: different curves -> ARGS");
	check(wcr_ecdh_derive(empty, b, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: empty key -> ARGS");
	check(wcr_ecdh_derive(a, no_pub, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_ARGS, "ECDH derive: peer without a public key -> ARGS");
	{
		/* a peer key that did not go through import: the point at infinity */
		EC_POINT* inf = EC_POINT_new(EC_KEY_get0_group(no_pub));
		ok = inf && EC_POINT_set_to_infinity(EC_KEY_get0_group(no_pub), inf) == 1 &&
			EC_KEY_set_public_key(no_pub, inf) == 1;
		check(ok && wcr_ecdh_derive(a, no_pub, WCR_HASH_SHA256, NULL, 0, NULL, 0, out, 32) == WCR_ERR_FORMAT,
			"ECDH derive: peer is the point at infinity -> FORMAT");
		EC_POINT_free(inf);
	}
	ok = 1;
	for (len = 0; len < sizeof(out); len++) if (out[len] != 0xAA) ok = 0;
	check(ok, "ECDH derive: rejected calls leave the output untouched");

cleanup:
	ERR_clear_error();
	EC_KEY_free(no_pub);
	EC_KEY_free(empty);
	wcr_ec_free(&a_pub);
	wcr_ec_free(&p384);
	wcr_ec_free(&c);
	wcr_ec_free(&b);
	wcr_ec_free(&a);
}
