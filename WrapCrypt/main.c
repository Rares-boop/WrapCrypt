/*
 * wrapcrypt smoke test: AES (CBC/PCBC/CFB/OFB/CTR, master key), hash/HMAC, DES (CBC), RSA and ECDSA keystores.
 * Prints PASS/FAIL per check and returns the number of failures.
 */
#define _CRT_SECURE_NO_WARNINGS

#include <wrapcrypt/aes.h>
#include <wrapcrypt/legacy/des.h>
#include <wrapcrypt/rsa.h>
#include <wrapcrypt/ecdsa.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>
#include <wrapcrypt/kdf.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
 /* Needed when OpenSSL is a DLL and gets FILE* from us (the PEM functions do). */
#include <openssl/applink.c>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR(p) mkdir((p), 0700)
#endif

#define PLAIN "wc_test_plain.bin"
#define ENC   "wc_test_enc.bin"
#define DEC   "wc_test_dec.bin"
#define BAD   "wc_test_bad.bin"
#define RSA_DIR "wc_test_rsa"
#define EC_DIR  "wc_test_ec"
#define MK_DIR  "wc_test_mk"

static int g_fail = 0;

static void check(int ok, const char* what) {
	printf("[%s] %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) g_fail++;
}

/* ---------- file helpers ---------- */

static int write_random_file(const char* path, size_t size) {
	unsigned char buf[4096];
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	while (size > 0) {
		size_t n = size < sizeof(buf) ? size : sizeof(buf);
		if (RAND_bytes(buf, (int)n) != 1 || fwrite(buf, 1, n, f) != n) { fclose(f); return -1; }
		size -= n;
	}
	return fclose(f) == 0 ? 0 : -1;
}

static int files_equal(const char* a, const char* b) {
	FILE* fa = fopen(a, "rb");
	FILE* fb = fopen(b, "rb");
	int eq = (fa && fb);
	while (eq) {
		int ca = fgetc(fa), cb = fgetc(fb);
		if (ca != cb) eq = 0;
		if (ca == EOF || cb == EOF) break;
	}
	if (fa) fclose(fa);
	if (fb) fclose(fb);
	return eq;
}

/* Copies src to dst minus the last byte (a ciphertext with an invalid length). */
static int truncate_copy(const char* src, const char* dst) {
	FILE* fs = fopen(src, "rb");
	FILE* fd;
	long size;
	int c;
	if (!fs) return -1;
	fseek(fs, 0, SEEK_END);
	size = ftell(fs);
	fseek(fs, 0, SEEK_SET);
	fd = fopen(dst, "wb");
	if (!fd) { fclose(fs); return -1; }
	while (size-- > 1 && (c = fgetc(fs)) != EOF) fputc(c, fd);
	fclose(fs);
	return fclose(fd) == 0 ? 0 : -1;
}

static void remove_key_files(const char* dir, const char* pub, const char* priv) {
	char p[512];
	snprintf(p, sizeof(p), "%s/%s", dir, pub);  remove(p);
	snprintf(p, sizeof(p), "%s/%s", dir, priv); remove(p);
}

static const size_t SIZES[] = { 0, 1, 7, 8, 9, 15, 16, 17, 1000, 4096, 100000 };
#define NSIZES (sizeof(SIZES) / sizeof(SIZES[0]))

/* ---------- AES ---------- */

typedef int (*file_fn)(const AES_KEY*, const char*, const char*);

static int aes_make_keys(int nbytes, AES_KEY* enc, AES_KEY* dec) {
	/* the caller owns the raw key: on the stack, wiped after the key schedules are built */
	unsigned char k[AES_256_BYTES];
	int rc = -1;
	if (RAND_bytes(k, nbytes) == 1) {
		rc = set_aes_key(k, (size_t)nbytes, enc, dec);
	}
	wcr_secure_wipe(k, sizeof(k));
	return rc;
}

/* stream = 1 for CFB/OFB/CTR: decryption uses the encrypt key schedule, no padding,
   so any length after the IV is valid and only a file shorter than the IV must fail. */
static void test_aes_mode(const char* name, file_fn enc_fn, file_fn dec_fn, int nbytes, int stream) {
	AES_KEY enc, dec;
	const AES_KEY* dkey;
	char msg[128];
	int ok = 1;
	size_t i;
	FILE* f;

	if (aes_make_keys(nbytes, &enc, &dec) != 0) {
		snprintf(msg, sizeof(msg), "AES-%d %s: set_aes_key", nbytes * 8, name);
		check(0, msg);
		return;
	}
	dkey = stream ? &enc : &dec;

	for (i = 0; i < NSIZES; i++) {
		if (write_random_file(PLAIN, SIZES[i]) != 0 ||
			enc_fn(&enc, PLAIN, ENC) != 0 ||
			dec_fn(dkey, ENC, DEC) != 0 ||
			!files_equal(PLAIN, DEC)) {
			printf("       roundtrip failed at %u bytes\n", (unsigned)SIZES[i]);
			ok = 0;
		}
	}
	snprintf(msg, sizeof(msg), "AES-%d %s: roundtrip on %u file sizes", nbytes * 8, name, (unsigned)NSIZES);
	check(ok, msg);

	if (stream) {
		f = fopen(BAD, "wb");
		if (f) { fwrite("short", 1, 5, f); fclose(f); }
		snprintf(msg, sizeof(msg), "AES-%d %s: rejects a file shorter than the IV", nbytes * 8, name);
		check(f && dec_fn(dkey, BAD, DEC) != 0, msg);
	}
	else {
		truncate_copy(ENC, BAD);
		snprintf(msg, sizeof(msg), "AES-%d %s: rejects truncated ciphertext", nbytes * 8, name);
		check(dec_fn(dkey, BAD, DEC) != 0, msg);
	}

	wcr_secure_wipe(&enc, sizeof(enc));
	wcr_secure_wipe(&dec, sizeof(dec));
}

static void test_aes(void) {
	AES_KEY enc;
	unsigned char k[20];

	printf("\n== AES ==\n");
	test_aes_mode("CBC", aes_cbc_encrypt_file, aes_cbc_decrypt_file, AES_128_BYTES, 0);
	test_aes_mode("CBC", aes_cbc_encrypt_file, aes_cbc_decrypt_file, AES_192_BYTES, 0);
	test_aes_mode("CBC", aes_cbc_encrypt_file, aes_cbc_decrypt_file, AES_256_BYTES, 0);
	test_aes_mode("PCBC", aes_pcbc_encrypt_file, aes_pcbc_decrypt_file, AES_256_BYTES, 0);
	test_aes_mode("CFB", aes_cfb_encrypt_file, aes_cfb_decrypt_file, AES_128_BYTES, 1);
	test_aes_mode("CFB", aes_cfb_encrypt_file, aes_cfb_decrypt_file, AES_256_BYTES, 1);
	test_aes_mode("OFB", aes_ofb_encrypt_file, aes_ofb_decrypt_file, AES_128_BYTES, 1);
	test_aes_mode("OFB", aes_ofb_encrypt_file, aes_ofb_decrypt_file, AES_256_BYTES, 1);
	test_aes_mode("CTR", aes_ctr_encrypt_file, aes_ctr_decrypt_file, AES_128_BYTES, 1);
	test_aes_mode("CTR", aes_ctr_encrypt_file, aes_ctr_decrypt_file, AES_256_BYTES, 1);

	/* invalid key length must fail */
	RAND_bytes(k, sizeof(k));
	check(set_aes_key(k, sizeof(k), &enc, NULL) != 0, "AES: rejects a 20-byte key");
	check(set_aes_key(NULL, AES_128_BYTES, &enc, NULL) != 0, "AES: rejects a NULL key");
	wcr_secure_wipe(k, sizeof(k));
}

/* ---------- AES master key ---------- */

/* Flips one bit in the last byte of a file (inside the wrapped key). */
static int flip_last_byte(const char* path) {
	FILE* f = fopen(path, "r+b");
	int c;
	if (!f) return -1;
	if (fseek(f, -1, SEEK_END) != 0 || (c = fgetc(f)) == EOF || fseek(f, -1, SEEK_END) != 0) { fclose(f); return -1; }
	fputc(c ^ 0x01, f);
	return fclose(f) == 0 ? 0 : -1;
}

static int file_exists(const char* path) {
	FILE* f = fopen(path, "rb");
	if (!f) return 0;
	fclose(f);
	return 1;
}

static int all_zero(const unsigned char* b, size_t n) {
	size_t i;
	for (i = 0; i < n; i++) if (b[i]) return 0;
	return 1;
}

static void test_master_key(void) {
	unsigned char mk[AES_256_BYTES], out[AES_256_BYTES];
	char path[512];
	int rc;

	printf("\n== AES master key ==\n");
	MKDIR(MK_DIR);
	snprintf(path, sizeof(path), "%s/%s", MK_DIR, "master.key"); remove(path);
	snprintf(path, sizeof(path), "%s/%s", MK_DIR, "master16.key"); remove(path);
	snprintf(path, sizeof(path), "%s/%s", MK_DIR, "master.key");

	RAND_bytes(mk, sizeof(mk));

	check(aes_save_master_key(MK_DIR, "master.key", "parola-de-test", mk, AES_256_BYTES) == 0,
		"MK: save 256-bit key");

	rc = aes_load_master_key(MK_DIR, "master.key", "parola-de-test", out, AES_256_BYTES);
	check(rc == 0 && memcmp(mk, out, AES_256_BYTES) == 0, "MK: load with the right password returns the same key");

	memset(out, 0xAA, sizeof(out));
	rc = aes_load_master_key(MK_DIR, "master.key", "parola-gresita", out, AES_256_BYTES);
	check(rc != 0, "MK: wrong password rejected");
	check(all_zero(out, sizeof(out)), "MK: output buffer zeroed on failure");
	check(file_exists(path), "MK: key file still exists after a wrong password");

	check(aes_save_master_key(MK_DIR, "master.key", "alta-parola", mk, AES_256_BYTES) != 0,
		"MK: refuses to overwrite an existing key");
	rc = aes_load_master_key(MK_DIR, "master.key", "parola-de-test", out, AES_256_BYTES);
	check(rc == 0 && memcmp(mk, out, AES_256_BYTES) == 0, "MK: existing key unchanged after refused save");

	check(aes_load_master_key(MK_DIR, "master.key", "parola-de-test", out, AES_128_BYTES) != 0,
		"MK: rejects a key length that does not match the file");

	check(aes_save_master_key(MK_DIR, "master16.key", "p", mk, AES_128_BYTES) == 0 &&
		aes_load_master_key(MK_DIR, "master16.key", "p", out, AES_128_BYTES) == 0 &&
		memcmp(mk, out, AES_128_BYTES) == 0, "MK: save + load 128-bit key");

	check(aes_save_master_key(MK_DIR, "../evil", "p", mk, AES_128_BYTES) != 0 &&
		aes_load_master_key(MK_DIR, "../master.key", "p", out, AES_128_BYTES) != 0,
		"MK: rejects names with path separators");

	check(flip_last_byte(path) == 0 &&
		aes_load_master_key(MK_DIR, "master.key", "parola-de-test", out, AES_256_BYTES) != 0,
		"MK: rejects a modified key file");

	wcr_secure_wipe(mk, sizeof(mk));
	wcr_secure_wipe(out, sizeof(out));
	remove(path);
	snprintf(path, sizeof(path), "%s/%s", MK_DIR, "master16.key"); remove(path);
}

/* ---------- hash / HMAC ---------- */

/* 1 if the first n bytes of b, as lowercase hex, equal hex */
static int eq_hex(const unsigned char* b, size_t n, const char* hex) {
	char s[2 * WCR_HASH_MAX_SIZE + 1];
	size_t i;
	if (n > WCR_HASH_MAX_SIZE || strlen(hex) != 2 * n) return 0;
	for (i = 0; i < n; i++) snprintf(s + 2 * i, 3, "%02x", b[i]);
	return strcmp(s, hex) == 0;
}

static void test_hash(void) {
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

	/* digest sizes and the NIST "abc" vectors, one per algorithm */
	for (i = 0; i < sizeof(V) / sizeof(V[0]); i++) {
		snprintf(msg, sizeof(msg), "hash: %s size is %u", V[i].name, (unsigned)V[i].size);
		check(hash_size(V[i].alg) == V[i].size, msg);
		snprintf(msg, sizeof(msg), "hash: %s(\"abc\") matches the NIST vector", V[i].name);
		check(hash_buffer(V[i].alg, (const unsigned char*)"abc", 3, out) == 0 &&
			eq_hex(out, V[i].size, V[i].abc), msg);
	}
	check(hash_size((wcr_hash_alg)99) == 0, "hash: size of an invalid algorithm is 0");

	check(hash_buffer(WCR_HASH_SHA256, NULL, 0, out) == 0 && eq_hex(out, 32, sha256_empty),
		"hash: SHA-256 of the empty message (NULL, 0)");
	check(hash_buffer(WCR_HASH_SHA256, NULL, 5, out) != 0, "hash: rejects NULL data with len > 0");
	check(hash_buffer((wcr_hash_alg)99, (const unsigned char*)"abc", 3, out) != 0, "hash: rejects an invalid algorithm");
	check(hash_buffer(WCR_HASH_SHA256, (const unsigned char*)"abc", 3, NULL) != 0, "hash: rejects NULL out");

	/* hash_file: small, empty, and a multi-chunk file that must match hash_buffer */
	f = fopen(PLAIN, "wb");
	if (f) { fwrite("abc", 1, 3, f); fclose(f); }
	check(f && hash_file(WCR_HASH_SHA256, PLAIN, out) == 0 && eq_hex(out, 32, V[2].abc),
		"hash_file: SHA-256 of a file containing \"abc\"");

	f = fopen(PLAIN, "wb");
	if (f) fclose(f);
	check(f && hash_file(WCR_HASH_SHA256, PLAIN, out) == 0 && eq_hex(out, 32, sha256_empty),
		"hash_file: SHA-256 of an empty file");

	big = (unsigned char*)malloc(big_len);
	if (big && RAND_bytes(big, (int)big_len) == 1 && (f = fopen(PLAIN, "wb")) != NULL) {
		fwrite(big, 1, big_len, f);
		fclose(f);
		check(hash_file(WCR_HASH_SHA512, PLAIN, out) == 0 &&
			hash_buffer(WCR_HASH_SHA512, big, big_len, out2) == 0 &&
			memcmp(out, out2, 64) == 0, "hash_file: multi-chunk file matches hash_buffer (SHA-512)");
	}
	else {
		check(0, "hash_file: multi-chunk file matches hash_buffer (SHA-512)");
	}
	free(big);

	check(hash_file(WCR_HASH_SHA256, "wc_test_missing_file", out) != 0, "hash_file: rejects a missing file");

	/* HMAC: RFC 4231 test cases 1-3 */
	memset(key1, 0x0b, sizeof(key1));
	memset(key3, 0xaa, sizeof(key3));
	memset(data3, 0xdd, sizeof(data3));

	check(hmac(WCR_HASH_SHA256, key1, sizeof(key1), (const unsigned char*)"Hi There", 8, out) == 0 &&
		eq_hex(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
		"hmac: RFC 4231 test case 1 (SHA-256)");
	check(hmac(WCR_HASH_SHA256, (const unsigned char*)"Jefe", 4,
		(const unsigned char*)"what do ya want for nothing?", 28, out) == 0 &&
		eq_hex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
		"hmac: RFC 4231 test case 2 (SHA-256)");
	check(hmac(WCR_HASH_SHA512, (const unsigned char*)"Jefe", 4,
		(const unsigned char*)"what do ya want for nothing?", 28, out) == 0 &&
		eq_hex(out, 64, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
			"9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"),
		"hmac: RFC 4231 test case 2 (SHA-512)");
	check(hmac(WCR_HASH_SHA256, key3, sizeof(key3), data3, sizeof(data3), out) == 0 &&
		eq_hex(out, 32, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
		"hmac: RFC 4231 test case 3 (SHA-256)");

	check(hmac(WCR_HASH_SHA256, key1, sizeof(key1), NULL, 0, out) == 0, "hmac: accepts an empty message");
	check(hmac(WCR_HASH_SHA256, NULL, 20, (const unsigned char*)"x", 1, out) != 0 &&
		hmac(WCR_HASH_SHA256, key1, 0, (const unsigned char*)"x", 1, out) != 0,
		"hmac: rejects a NULL or empty key");
	check(hmac((wcr_hash_alg)99, key1, sizeof(key1), (const unsigned char*)"x", 1, out) != 0,
		"hmac: rejects an invalid algorithm");

	/* hmac_file: RFC 4231 TC2 from a file, empty file, multi-chunk file vs hmac on the buffer */
	f = fopen(PLAIN, "wb");
	if (f) { fwrite("what do ya want for nothing?", 1, 28, f); fclose(f); }
	check(f && hmac_file(WCR_HASH_SHA256, (const unsigned char*)"Jefe", 4, PLAIN, out) == 0 &&
		eq_hex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
		"hmac_file: RFC 4231 test case 2 from a file (SHA-256)");

	f = fopen(PLAIN, "wb");
	if (f) fclose(f);
	check(f && hmac_file(WCR_HASH_SHA256, key1, sizeof(key1), PLAIN, out) == 0 &&
		hmac(WCR_HASH_SHA256, key1, sizeof(key1), NULL, 0, out2) == 0 &&
		memcmp(out, out2, 32) == 0, "hmac_file: empty file matches hmac of the empty message");

	big = (unsigned char*)malloc(big_len);
	if (big && RAND_bytes(big, (int)big_len) == 1 && (f = fopen(PLAIN, "wb")) != NULL) {
		fwrite(big, 1, big_len, f);
		fclose(f);
		check(hmac_file(WCR_HASH_SHA512, key3, sizeof(key3), PLAIN, out) == 0 &&
			hmac(WCR_HASH_SHA512, key3, sizeof(key3), big, big_len, out2) == 0 &&
			memcmp(out, out2, 64) == 0, "hmac_file: multi-chunk file matches hmac (SHA-512)");
	}
	else {
		check(0, "hmac_file: multi-chunk file matches hmac (SHA-512)");
	}
	free(big);

	check(hmac_file(WCR_HASH_SHA256, key1, sizeof(key1), "wc_test_missing_file", out) != 0,
		"hmac_file: rejects a missing file");
	check(hmac_file(WCR_HASH_SHA256, NULL, 20, PLAIN, out) != 0 &&
		hmac_file(WCR_HASH_SHA256, key1, 0, PLAIN, out) != 0,
		"hmac_file: rejects a NULL or empty key");
	check(hmac_file((wcr_hash_alg)99, key1, sizeof(key1), PLAIN, out) != 0,
		"hmac_file: rejects an invalid algorithm");
	remove(PLAIN);

	wcr_secure_wipe(out, sizeof(out));
	wcr_secure_wipe(out2, sizeof(out2));
}

/* ---------- KDF ---------- */

static size_t from_hex(const char* hex, unsigned char* out, size_t cap) {
	size_t n = 0;
	unsigned int b;
	while (hex[0] && hex[1] && n < cap) {
		if (sscanf(hex, "%2x", &b) != 1) return 0;
		out[n++] = (unsigned char)b;
		hex += 2;
	}
	return n;
}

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
		info_len ? info : NULL, info_len, okm, L) == 0 && memcmp(okm, expect, L) == 0, msg);
	wcr_secure_wipe(okm, sizeof(okm));
}

static void test_kdf(void) {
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
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, out, 255 * 32) == 0,
		"hkdf: accepts the maximum length (255 blocks)");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, out, 255 * 32 + 1) != 0,
		"hkdf: rejects more than 255 blocks");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, NULL, 32, NULL, 0, out, 32) != 0 &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, 0, NULL, 0, out, 32) != 0,
		"hkdf: rejects a NULL or empty ikm");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 5, key, sizeof(key), NULL, 0, out, 32) != 0 &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 5, out, 32) != 0,
		"hkdf: rejects NULL salt or info with a non-zero length");
	check(wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, NULL, 32) != 0 &&
		wcr_hkdf(WCR_HASH_SHA256, NULL, 0, key, sizeof(key), NULL, 0, out, 0) != 0,
		"hkdf: rejects a NULL or empty output");
	check(wcr_hkdf((wcr_hash_alg)99, NULL, 0, key, sizeof(key), NULL, 0, out, 32) != 0,
		"hkdf: rejects an invalid algorithm");

	wcr_secure_wipe(out, sizeof(out));
	wcr_secure_wipe(key, sizeof(key));
}

/* ---------- DES ---------- */

static void test_des(void) {
	DES_cblock key;
	DES_key_schedule ks;
	size_t i;
	int ok = 1;

	printf("\n== DES ==\n");
	check(set_des_key(&key, &ks) == 0, "DES: set_des_key");

	for (i = 0; i < NSIZES; i++) {
		if (write_random_file(PLAIN, SIZES[i]) != 0 ||
			des_cbc_encrypt_file(&ks, PLAIN, ENC) != 0 ||
			des_cbc_decrypt_file(&ks, ENC, DEC) != 0 ||
			!files_equal(PLAIN, DEC)) {
			printf("       roundtrip failed at %u bytes\n", (unsigned)SIZES[i]);
			ok = 0;
		}
	}
	check(ok, "DES CBC: roundtrip on all file sizes");

	truncate_copy(ENC, BAD);
	check(des_cbc_decrypt_file(&ks, BAD, DEC) != 0, "DES CBC: rejects truncated ciphertext");

	wcr_secure_wipe(&key, sizeof(key));
	wcr_secure_wipe(&ks, sizeof(ks));
}

/* ---------- RSA ---------- */

/* Compares two RSA public keys by their DER encoding (works on 1.0.2 and later). */
static int rsa_same_pub(RSA* a, RSA* b) {
	unsigned char* da = NULL, * db = NULL;
	int la = i2d_RSAPublicKey(a, &da);
	int lb = i2d_RSAPublicKey(b, &db);
	int eq = la > 0 && la == lb && memcmp(da, db, (size_t)la) == 0;
	OPENSSL_free(da);
	OPENSSL_free(db);
	return eq;
}

static void test_rsa(void) {
	RSA* first = NULL;
	RSA* second = NULL;
	RSA* wrong = NULL;
	char* pw;
	unsigned char session[32], wrapped[512], unwrapped[512];
	int wlen, ulen;

	printf("\n== RSA ==\n");
	MKDIR(RSA_DIR);
	remove_key_files(RSA_DIR, RSA_PUB, RSA_PRIV);

	/* load_rsa_keys wipes and frees the password (current API), so it gets a heap copy */
	pw = _strdup("parola-de-test");
	check(load_rsa_keys(&first, 3072, RSA_DIR, &pw) == 0 && first != NULL, "RSA: generate + save 3072-bit key");
	check(pw == NULL, "RSA: password pointer cleared after the call");
	check(first && RSA_size(first) * 8 == 3072, "RSA: key is 3072 bits");

	pw = _strdup("parola-de-test");
	check(load_rsa_keys(&second, 3072, RSA_DIR, &pw) == 0 && second != NULL, "RSA: reload from disk");
	check(first && second && rsa_same_pub(first, second), "RSA: reloaded key matches the generated one");

	pw = _strdup("parola-gresita");
	check(load_rsa_keys(&wrong, 3072, RSA_DIR, &pw) != 0 && wrong == NULL, "RSA: wrong password rejected");
	ERR_clear_error();

	/* the chat flow: wrap a random AES session key with OAEP and unwrap it */
	if (first && second && RAND_bytes(session, sizeof(session)) == 1) {
		wlen = RSA_public_encrypt(sizeof(session), session, wrapped, first, RSA_PKCS1_OAEP_PADDING);
		ulen = wlen > 0 ? RSA_private_decrypt(wlen, wrapped, unwrapped, second, RSA_PKCS1_OAEP_PADDING) : -1;
		check(ulen == (int)sizeof(session) && memcmp(session, unwrapped, sizeof(session)) == 0,
			"RSA: OAEP wrap/unwrap of a 32-byte session key");
	}
	else {
		check(0, "RSA: OAEP wrap/unwrap of a 32-byte session key");
	}

	wcr_secure_wipe(session, sizeof(session));
	wcr_secure_wipe(unwrapped, sizeof(unwrapped));
	rsa_free_key(&first);
	rsa_free_key(&second);
	rsa_free_key(&wrong);
}

/* ---------- ECDSA ---------- */

static void test_ecdsa(void) {
	EC_KEY* first = NULL;
	EC_KEY* second = NULL;
	EC_KEY* other = NULL;
	wcr_key_status st = WCR_KEY_ERROR;
	const char* pw = "parola-de-test";
	const char* msg = "mesaj de test pentru semnatura";
	unsigned char dgst[SHA256_DIGEST_LENGTH];
	unsigned char* sig = NULL;
	unsigned int siglen = 0;

	printf("\n== ECDSA ==\n");
	MKDIR(EC_DIR);
	remove_key_files(EC_DIR, ECDSA_PUB, ECDSA_PRIV);

	check(load_ec_keypair(&first, NID_X9_62_prime256v1, EC_DIR, pw, &st) == 0 && first != NULL,
		"ECDSA: generate + save P-256 key");
	check(st == WCR_KEY_CREATED, "ECDSA: status is WCR_KEY_CREATED");

	check(load_ec_keypair(&second, NID_X9_62_prime256v1, EC_DIR, pw, &st) == 0 && second != NULL,
		"ECDSA: reload from disk");
	check(st == WCR_KEY_OK, "ECDSA: status is WCR_KEY_OK");
	check(first && second &&
		EC_POINT_cmp(EC_KEY_get0_group(first), EC_KEY_get0_public_key(first),
			EC_KEY_get0_public_key(second), NULL) == 0,
		"ECDSA: reloaded key matches the generated one");

	check(load_ec_keypair(&other, NID_X9_62_prime256v1, EC_DIR, "parola-gresita", &st) != 0 && other == NULL,
		"ECDSA: wrong password rejected");
	check(load_ec_keypair(&other, NID_secp384r1, EC_DIR, pw, &st) != 0 && other == NULL,
		"ECDSA: key on a different curve rejected");
	ERR_clear_error();

	/* sign with the generated key, verify with the reloaded one */
	SHA256((const unsigned char*)msg, strlen(msg), dgst);
	if (first && second && (sig = (unsigned char*)OPENSSL_malloc((size_t)ECDSA_size(first))) != NULL &&
		ECDSA_sign(0, dgst, sizeof(dgst), sig, &siglen, first) == 1) {
		check(ECDSA_verify(0, dgst, sizeof(dgst), sig, (int)siglen, second) == 1, "ECDSA: sign + verify");
		dgst[0] ^= 0x01;
		check(ECDSA_verify(0, dgst, sizeof(dgst), sig, (int)siglen, second) != 1, "ECDSA: verify rejects a changed message");
	}
	else {
		check(0, "ECDSA: sign + verify");
	}
	ERR_clear_error();

	OPENSSL_free(sig);
	EC_KEY_free(first);
	EC_KEY_free(second);
	EC_KEY_free(other);
}

int main(void) {
	OpenSSL_add_all_algorithms();   /* PKCS8 needs the cipher table on 1.0.x */
	ERR_load_crypto_strings();

	test_aes();
	test_master_key();
	test_hash();
	test_kdf();
	test_des();
	test_rsa();
	test_ecdsa();

	remove(PLAIN); remove(ENC); remove(DEC); remove(BAD);

	printf("\n%s: %d failure(s)\n", g_fail ? "FAILED" : "ALL PASSED", g_fail);

	EVP_cleanup();
	ERR_free_strings();
	return g_fail;
}
