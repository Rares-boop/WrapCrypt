/* wrapcrypt smoke test: hash and HMAC (NIST and RFC 4231 vectors). */
#include "test_util.h"

void test_hash(void) {
	static const struct { wcr_hash_alg alg; size_t size; const char* name; const char* abc; } V[] = {
		{ WCR_HASH_MD5,    16, "MD5",     "900150983cd24fb0d6963f7d28e17f72" },
		{ WCR_HASH_SHA1,   20, "SHA-1",   "a9993e364706816aba3e25717850c26c9cd0d89d" },
		{ WCR_HASH_SHA256, 32, "SHA-256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
		{ WCR_HASH_SHA384, 48, "SHA-384", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
										  "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7" },
		{ WCR_HASH_SHA512, 64, "SHA-512", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
										  "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" },
	};
	const char* sha256_empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
	unsigned char out[WCR_HASH_MAX_SIZE], out2[WCR_HASH_MAX_SIZE];
	unsigned char key1[20], key3[20], data3[50];
	unsigned char* big = NULL;
	const size_t big_len = 200000 + 123;   /* several 64 KB chunks, last one partial */
	char msg[128];
	size_t i;
	FILE* f;

	printf("\n== hash / HMAC ==\n");

	/* the enum values are stored in WCRF headers: they must never change */
	check(WCR_HASH_MD5 == 0 && WCR_HASH_SHA1 == 1 && WCR_HASH_SHA256 == 2 &&
		WCR_HASH_SHA384 == 3 && WCR_HASH_SHA512 == 4, "hash: wcr_hash_alg values are stable (ABI)");

	/* digest sizes and the NIST "abc" vectors, one per algorithm */
	for (i = 0; i < sizeof(V) / sizeof(V[0]); i++) {
		snprintf(msg, sizeof(msg), "hash: %s size is %u", V[i].name, (unsigned)V[i].size);
		check(wcr_hash_size(V[i].alg) == V[i].size, msg);
		snprintf(msg, sizeof(msg), "hash: %s(\"abc\") matches the NIST vector", V[i].name);
		check(wcr_hash(V[i].alg, (const unsigned char*)"abc", 3, out) == WCR_OK &&
			eq_hex(out, V[i].size, V[i].abc), msg);
	}
	check(wcr_hash_size((wcr_hash_alg)99) == 0, "hash: size of an invalid algorithm is 0");

	check(wcr_hash(WCR_HASH_SHA256, NULL, 0, out) == WCR_OK && eq_hex(out, 32, sha256_empty),
		"hash: SHA-256 of the empty message (NULL, 0)");
	check(wcr_hash(WCR_HASH_SHA256, NULL, 5, out) == WCR_ERR_ARGS, "hash: rejects NULL data with len > 0");
	check(wcr_hash((wcr_hash_alg)99, (const unsigned char*)"abc", 3, out) == WCR_ERR_ARGS, "hash: rejects an invalid algorithm");
	check(wcr_hash(WCR_HASH_SHA256, (const unsigned char*)"abc", 3, NULL) == WCR_ERR_ARGS, "hash: rejects NULL out");

	/* hash_file: small, empty, and a multi-chunk file that must match hash_buffer */
	f = fopen(PLAIN, "wb");
	if (f) { fwrite("abc", 1, 3, f); fclose(f); }
	check(f && wcr_hash_file(WCR_HASH_SHA256, PLAIN, out) == WCR_OK && eq_hex(out, 32, V[2].abc),
		"hash_file: SHA-256 of a file containing \"abc\"");

	f = fopen(PLAIN, "wb");
	if (f) fclose(f);
	check(f && wcr_hash_file(WCR_HASH_SHA256, PLAIN, out) == WCR_OK && eq_hex(out, 32, sha256_empty),
		"hash_file: SHA-256 of an empty file");

	big = (unsigned char*)malloc(big_len);
	if (big && RAND_bytes(big, (int)big_len) == 1 && (f = fopen(PLAIN, "wb")) != NULL) {
		fwrite(big, 1, big_len, f);
		fclose(f);
		check(wcr_hash_file(WCR_HASH_SHA512, PLAIN, out) == WCR_OK &&
			wcr_hash(WCR_HASH_SHA512, big, big_len, out2) == WCR_OK &&
			memcmp(out, out2, 64) == 0, "hash_file: multi-chunk file matches wcr_hash (SHA-512)");
	}
	else {
		check(0, "hash_file: multi-chunk file matches wcr_hash (SHA-512)");
	}
	free(big);

	check(wcr_hash_file(WCR_HASH_SHA256, "wc_test_missing_file", out) == WCR_ERR_NOT_FOUND,
		"hash_file: missing file -> NOT_FOUND");
	check(wcr_hash_file(WCR_HASH_SHA256, NULL, out) == WCR_ERR_ARGS &&
		wcr_hash_file(WCR_HASH_SHA256, PLAIN, NULL) == WCR_ERR_ARGS,
		"hash_file: NULL path or out -> ARGS");
	check(wcr_hash_file((wcr_hash_alg)99, PLAIN, out) == WCR_ERR_ARGS,
		"hash_file: invalid algorithm -> ARGS");

	/* HMAC: RFC 4231 test cases 1-3 */
	memset(key1, 0x0b, sizeof(key1));
	memset(key3, 0xaa, sizeof(key3));
	memset(data3, 0xdd, sizeof(data3));

	check(wcr_hmac(WCR_HASH_SHA256, key1, sizeof(key1), (const unsigned char*)"Hi There", 8, out) == WCR_OK &&
		eq_hex(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
		"hmac: RFC 4231 test case 1 (SHA-256)");
	check(wcr_hmac(WCR_HASH_SHA256, (const unsigned char*)"Jefe", 4,
		(const unsigned char*)"what do ya want for nothing?", 28, out) == WCR_OK &&
		eq_hex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
		"hmac: RFC 4231 test case 2 (SHA-256)");
	check(wcr_hmac(WCR_HASH_SHA512, (const unsigned char*)"Jefe", 4,
		(const unsigned char*)"what do ya want for nothing?", 28, out) == WCR_OK &&
		eq_hex(out, 64, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
			"9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"),
		"hmac: RFC 4231 test case 2 (SHA-512)");
	check(wcr_hmac(WCR_HASH_SHA256, key3, sizeof(key3), data3, sizeof(data3), out) == WCR_OK &&
		eq_hex(out, 32, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
		"hmac: RFC 4231 test case 3 (SHA-256)");

	check(wcr_hmac(WCR_HASH_SHA256, key1, sizeof(key1), NULL, 0, out) == WCR_OK, "hmac: accepts an empty message");
	check(wcr_hmac(WCR_HASH_SHA256, NULL, 20, (const unsigned char*)"x", 1, out) == WCR_ERR_ARGS &&
		wcr_hmac(WCR_HASH_SHA256, key1, 0, (const unsigned char*)"x", 1, out) == WCR_ERR_ARGS,
		"hmac: rejects a NULL or empty key");
	check(wcr_hmac((wcr_hash_alg)99, key1, sizeof(key1), (const unsigned char*)"x", 1, out) == WCR_ERR_ARGS,
		"hmac: rejects an invalid algorithm");

	/* hmac_file: RFC 4231 TC2 from a file, empty file, multi-chunk file vs hmac on the buffer */
	f = fopen(PLAIN, "wb");
	if (f) { fwrite("what do ya want for nothing?", 1, 28, f); fclose(f); }
	check(f && wcr_hmac_file(WCR_HASH_SHA256, (const unsigned char*)"Jefe", 4, PLAIN, out) == WCR_OK &&
		eq_hex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
		"hmac_file: RFC 4231 test case 2 from a file (SHA-256)");

	f = fopen(PLAIN, "wb");
	if (f) fclose(f);
	check(f && wcr_hmac_file(WCR_HASH_SHA256, key1, sizeof(key1), PLAIN, out) == WCR_OK &&
		wcr_hmac(WCR_HASH_SHA256, key1, sizeof(key1), NULL, 0, out2) == WCR_OK &&
		memcmp(out, out2, 32) == 0, "hmac_file: empty file matches hmac of the empty message");

	big = (unsigned char*)malloc(big_len);
	if (big && RAND_bytes(big, (int)big_len) == 1 && (f = fopen(PLAIN, "wb")) != NULL) {
		fwrite(big, 1, big_len, f);
		fclose(f);
		check(wcr_hmac_file(WCR_HASH_SHA512, key3, sizeof(key3), PLAIN, out) == WCR_OK &&
			wcr_hmac(WCR_HASH_SHA512, key3, sizeof(key3), big, big_len, out2) == WCR_OK &&
			memcmp(out, out2, 64) == 0, "hmac_file: multi-chunk file matches wcr_hmac (SHA-512)");
	}
	else {
		check(0, "hmac_file: multi-chunk file matches wcr_hmac (SHA-512)");
	}
	free(big);

	check(wcr_hmac_file(WCR_HASH_SHA256, key1, sizeof(key1), "wc_test_missing_file", out) == WCR_ERR_NOT_FOUND,
		"hmac_file: missing file -> NOT_FOUND");
	check(wcr_hmac_file(WCR_HASH_SHA256, NULL, 20, PLAIN, out) == WCR_ERR_ARGS &&
		wcr_hmac_file(WCR_HASH_SHA256, key1, 0, PLAIN, out) == WCR_ERR_ARGS,
		"hmac_file: rejects a NULL or empty key");
	check(wcr_hmac_file((wcr_hash_alg)99, key1, sizeof(key1), PLAIN, out) == WCR_ERR_ARGS,
		"hmac_file: rejects an invalid algorithm");
	remove(PLAIN);

	wcr_secure_wipe(out, sizeof(out));
	wcr_secure_wipe(out2, sizeof(out2));
}
