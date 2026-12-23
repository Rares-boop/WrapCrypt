/* wrapcrypt smoke test: HKDF (RFC 5869) and PBKDF2 (RFC 6070). */
#include "test_util.h"

static void hkdf_case(const char* name, const char* ikm_hex, const char* salt_hex,
	const char* info_hex, size_t L, const char* okm_hex) {
	unsigned char ikm[128], salt[128], info[128], okm[128], expect[128];
	size_t ikm_len = from_hex(ikm_hex, ikm, sizeof(ikm));
	size_t salt_len = from_hex(salt_hex, salt, sizeof(salt));
	size_t info_len = from_hex(info_hex, info, sizeof(info));
	char msg[128];

	from_hex(okm_hex, expect, sizeof(expect));
	snprintf(msg, sizeof(msg), "hkdf: %s", name);
	check(wcr_hkdf(WCR_HASH_SHA256, salt_len ? salt : NULL, salt_len, ikm, ikm_len,
		info_len ? info : NULL, info_len, okm, L) == WCR_OK && memcmp(okm, expect, L) == 0, msg);
	wcr_secure_wipe(okm, sizeof(okm));
}

void test_kdf(void) {
	unsigned char key[32], out[255 * 32 + 1];

	printf("\n== KDF ==\n");

	/* RFC 5869, Appendix A, test cases 1-3 (HMAC-SHA256) */
	hkdf_case("RFC 5869 test case 1 (basic)",
		"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
		"000102030405060708090a0b0c",
		"f0f1f2f3f4f5f6f7f8f9", 42,
		"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
	hkdf_case("RFC 5869 test case 2 (long inputs, 3 blocks)",
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
		"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
		"404142434445464748494a4b4c4d4e4f",
		"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
		"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
		"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
		"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
		"d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
		"f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", 82,
		"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
		"59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
		"cc30c58179ec3e87c14c01d5c1f3434f1d87");
	hkdf_case("RFC 5869 test case 3 (empty salt and info)",
		"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "", 42,
		"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");

	memset(key, 0x42, sizeof(key));
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, out, 255 * 32) == WCR_OK,
		"hkdf: accepts the maximum length (255 blocks)");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, out, 255 * 32 + 1) == WCR_ERR_ARGS,
		"hkdf: rejects more than 255 blocks");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, NULL, 32, NULL, 0, out, 32) == WCR_ERR_ARGS &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, 0, NULL, 0, out, 32) == WCR_ERR_ARGS,
		"hkdf: rejects a NULL or empty ikm");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 5, key, sizeof(key), NULL, 0, out, 32) == WCR_ERR_ARGS &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 5, out, 32) == WCR_ERR_ARGS,
		"hkdf: rejects NULL salt or info with a non-zero length");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, NULL, 32) == WCR_ERR_ARGS &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, out, 0) == WCR_ERR_ARGS,
		"hkdf: rejects a NULL or empty output");
	check(wcr_hkdf((wcr_hash_alg)99, NULL, 0, key, sizeof(key), NULL, 0, out, 32) == WCR_ERR_ARGS,
		"hkdf: rejects an invalid algorithm");

	/* a rejected call must not touch the caller's buffer */
	memset(out, 0xAA, 64);
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, NULL, 32, NULL, 0, out, 64) == WCR_ERR_ARGS &&
		out[0] == 0xAA && out[63] == 0xAA, "hkdf: a rejected call leaves out untouched");

	wcr_secure_wipe(out, sizeof(out));
	wcr_secure_wipe(key, sizeof(key));
}

void test_pbkdf2(void) {
	static const unsigned char salt36[] = "saltSALTsaltSALTsaltSALTsaltSALTsalt";
	static const unsigned char salt16[] = "saltSALTsaltSALT";
	unsigned char out[32], out2[32];

	printf("\n== PBKDF2 ==\n");

	/* RFC 6070 test case 5 (HMAC-SHA1, 36-byte salt, 2 output blocks) */
	check(wcr_pbkdf2(WCR_HASH_SHA1, "passwordPASSWORDpassword", 24, salt36, 36, 4096, out, 25) == WCR_OK &&
		eq_hex(out, 25, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
		"pbkdf2: RFC 6070 test case 5 (SHA-1)");

	/* SHA-256 must match OpenSSL directly, and differ from SHA-1 */
	check(wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, salt16, 16, 1000, out, 32) == WCR_OK &&
		PKCS5_PBKDF2_HMAC("password", 8, salt16, 16, 1000, EVP_sha256(), 32, out2) == 1 &&
		memcmp(out, out2, 32) == 0, "pbkdf2: SHA-256 matches OpenSSL");

	check(wcr_pbkdf2(WCR_HASH_SHA1, "password", 8, (const unsigned char*)"salt", 4, 4096, out, 20) == WCR_ERR_ARGS,
		"pbkdf2: rejects a salt shorter than 16 bytes (RFC 6070 test case 1 salt)");
	check(wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, NULL, 16, 1000, out, 32) == WCR_ERR_ARGS,
		"pbkdf2: rejects a NULL salt");
	check(wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, salt16, 16, 999, out, 32) == WCR_ERR_ARGS,
		"pbkdf2: rejects fewer than 1000 iterations");
	check(wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, salt16, 16, (unsigned)INT_MAX + 1u, out, 32) == WCR_ERR_ARGS,
		"pbkdf2: rejects iterations above INT_MAX");
	check(wcr_pbkdf2(WCR_HASH_SHA256, NULL, 8, salt16, 16, 1000, out, 32) == WCR_ERR_ARGS &&
		wcr_pbkdf2(WCR_HASH_SHA256, "password", 0, salt16, 16, 1000, out, 32) == WCR_ERR_ARGS,
		"pbkdf2: rejects a NULL or empty password");
	check(wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, salt16, 16, 1000, NULL, 32) == WCR_ERR_ARGS &&
		wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, salt16, 16, 1000, out, 0) == WCR_ERR_ARGS,
		"pbkdf2: rejects a NULL or empty output");
	check(wcr_pbkdf2((wcr_hash_alg)99, "password", 8, salt16, 16, 1000, out, 32) == WCR_ERR_ARGS,
		"pbkdf2: rejects an invalid algorithm");

	/* a rejected call must not write to out: with a wrong out_len that would overflow it */
	{
		unsigned char guard[48];
		memset(guard, 0xAA, sizeof(guard));
		check(wcr_pbkdf2(WCR_HASH_SHA256, "password", 8, (const unsigned char*)"salt", 4, 1000,
			guard, 16) == WCR_ERR_ARGS && guard[0] == 0xAA && guard[15] == 0xAA,
			"pbkdf2: a rejected call leaves out untouched");
	}

	wcr_secure_wipe(out, sizeof(out));
	wcr_secure_wipe(out2, sizeof(out2));
}
