/*
 * wrapcrypt smoke test: AES (CBC/PCBC/CFB/OFB/CTR, master key), DES (CBC), RSA and ECDSA keystores.
 * Prints PASS/FAIL per check and returns the number of failures.
 */
#define _CRT_SECURE_NO_WARNINGS

#include <wrapcrypt/aes.h>
#include <wrapcrypt/legacy/des.h>
#include <wrapcrypt/rsa.h>
#include <wrapcrypt/ecdsa.h>
#include <wrapcrypt/common.h>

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
	test_des();
	test_rsa();
	test_ecdsa();

	remove(PLAIN); remove(ENC); remove(DEC); remove(BAD);

	printf("\n%s: %d failure(s)\n", g_fail ? "FAILED" : "ALL PASSED", g_fail);

	EVP_cleanup();
	ERR_free_strings();
	return g_fail;
}
