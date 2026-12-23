/* wrapcrypt smoke test: legacy AES file modes (CBC, PCBC, CFB, OFB, CTR). */
#include "test_util.h"

#include <openssl/aes.h>
#include <openssl/modes.h>

typedef int (*file_fn)(const AES_KEY*, const char*, const char*);

enum { M_CBC, M_PCBC, M_CFB, M_OFB, M_CTR };

/* Reads a whole file into a new buffer. Caller frees. */
static unsigned char* aes_slurp(const char* path, size_t* len) {
	FILE* f = fopen(path, "rb");
	unsigned char* buf = NULL;
	long size;

	*len = 0;
	if (!f) return NULL;
	if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
		fclose(f);
		return NULL;
	}
	buf = (unsigned char*)malloc((size_t)size + 1);
	if (buf) *len = fread(buf, 1, (size_t)size, f);
	fclose(f);
	return buf;
}

static int aes_write(const char* path, const unsigned char* data, size_t len) {
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
	return fclose(f) == 0 ? 0 : -1;
}

/*
 * Reference decryption, independent of the hand-written loops: OpenSSL's own
 * AES_cbc_encrypt, AES_cfb128_encrypt, AES_ofb128_encrypt and CRYPTO_ctr128_encrypt,
 * and a textbook PCBC loop. Input: IV (16) || ciphertext. Returns 0 on success.
 */
static int aes_ref_decrypt(int mode, const unsigned char* raw, int bits,
	const unsigned char* file, size_t n, unsigned char** pt, size_t* pt_len) {
	AES_KEY ek, dk;
	unsigned char iv[16], ecount[16];
	unsigned int ctr_num = 0;
	int num = 0;
	size_t clen, k, q;
	unsigned char pad;

	*pt = NULL;
	*pt_len = 0;
	if (n < 16) return -1;
	clen = n - 16;
	*pt = (unsigned char*)malloc(clen + 1);
	if (!*pt) return -1;
	memcpy(iv, file, 16);
	AES_set_encrypt_key(raw, bits, &ek);
	AES_set_decrypt_key(raw, bits, &dk);

	switch (mode) {
	case M_CBC:
	case M_PCBC:
		if (clen == 0 || clen % 16 != 0) return -1;
		if (mode == M_CBC) {
			AES_cbc_encrypt(file + 16, *pt, clen, &dk, iv, AES_DECRYPT);
		}
		else {
			unsigned char d[16];
			for (k = 0; k < clen; k += 16) {
				AES_decrypt(file + 16 + k, d, &dk);
				for (q = 0; q < 16; q++) {
					(*pt)[k + q] = d[q] ^ iv[q];
					iv[q] = (*pt)[k + q] ^ file[16 + k + q];
				}
			}
		}
		pad = (*pt)[clen - 1];
		if (pad < 1 || pad > 16) return -1;
		for (k = clen - pad; k < clen; k++) if ((*pt)[k] != pad) return -1;
		*pt_len = clen - pad;
		return 0;
	case M_CFB:
		AES_cfb128_encrypt(file + 16, *pt, clen, &ek, iv, &num, AES_DECRYPT);
		break;
	case M_OFB:
		AES_ofb128_encrypt(file + 16, *pt, clen, &ek, iv, &num);
		break;
	case M_CTR:
		memset(ecount, 0, sizeof(ecount));
		CRYPTO_ctr128_encrypt(file + 16, *pt, clen, &ek, iv, ecount, &ctr_num, (block128_f)AES_encrypt);
		break;
	default:
		return -1;
	}
	*pt_len = clen;
	return 0;
}

/* Writes IV || CBC(pt) built with OpenSSL, so the padding inside can be chosen freely. */
static int aes_forge_cbc(const char* path, const AES_KEY* ek, const unsigned char* pt, size_t len) {
	unsigned char buf[16 + 64], iv[16];
	if (len == 0 || len % 16 != 0 || len > 64) return -1;
	if (RAND_bytes(buf, 16) != 1) return -1;
	memcpy(iv, buf, 16);
	AES_cbc_encrypt(pt, buf + 16, len, ek, iv, AES_ENCRYPT);
	return aes_write(path, buf, 16 + len);
}

static void test_aes_mode(const char* name, int mode, file_fn enc_fn, file_fn dec_fn, int nbytes) {
	static const size_t sizes[] = { 0, 1, 15, 16, 17, 31, 32, 33, 4095, 4096, 4097, 100003 };
	const int stream = (mode == M_CFB || mode == M_OFB || mode == M_CTR);
	unsigned char raw[32];
	AES_KEY enc, dec;
	const AES_KEY* dkey;
	unsigned char* plain = NULL;
	unsigned char* a = NULL;
	unsigned char* ref = NULL;
	size_t i, na, nref, expected;
	int rc, rt_ok = 1, ref_ok = 1, size_ok = 1;
	char msg[160];

	if (RAND_bytes(raw, nbytes) != 1 || wcr_aes_set_key(raw, (size_t)nbytes, &enc, &dec) != WCR_OK) {
		snprintf(msg, sizeof(msg), "AES-%d %s: wcr_aes_set_key", nbytes * 8, name);
		check(0, msg);
		return;
	}
	dkey = stream ? &enc : &dec;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		plain = (unsigned char*)malloc(sizes[i] + 1);
		if (!plain || RAND_bytes(plain, (int)sizes[i] + 1) != 1 || aes_write(PLAIN, plain, sizes[i]) != 0) {
			rt_ok = ref_ok = size_ok = 0;
			free(plain); plain = NULL;
			continue;
		}
		remove(ENC); remove(DEC);

		rc = enc_fn(&enc, PLAIN, ENC);

		a = aes_slurp(ENC, &na);
		expected = stream ? 16 + sizes[i] : 16 + (sizes[i] / 16 + 1) * 16;
		if (rc != WCR_OK || !a || na != expected) size_ok = 0;

		if (rc != WCR_OK || !a || aes_ref_decrypt(mode, raw, nbytes * 8, a, na, &ref, &nref) != 0 ||
			nref != sizes[i] || (nref && memcmp(ref, plain, nref) != 0)) ref_ok = 0;
		free(ref); ref = NULL;
		free(a); a = NULL;

		if (rc == WCR_OK) rc = dec_fn(dkey, ENC, DEC);
		a = aes_slurp(DEC, &na);
		if (rc != WCR_OK || !a || na != sizes[i] || (na && memcmp(a, plain, na) != 0)) {
			printf("       round trip failed at %u bytes (rc %d)\n", (unsigned)sizes[i], rc);
			rt_ok = 0;
		}
		free(a); a = NULL;
		free(plain); plain = NULL;
	}

	snprintf(msg, sizeof(msg), "AES-%d %s: output size is IV + %s", nbytes * 8, name,
		stream ? "plaintext length" : "whole blocks with 1..16 bytes of padding");
	check(size_ok, msg);
	snprintf(msg, sizeof(msg), "AES-%d %s: OpenSSL reference decrypts the hand-written mode", nbytes * 8, name);
	check(ref_ok, msg);
	snprintf(msg, sizeof(msg), "AES-%d %s: round trip on every size", nbytes * 8, name);
	check(rt_ok, msg);

	/* malformed input */
	remove(DEC);
	if (stream) {
		aes_write(BAD, (const unsigned char*)"short", 5);
		snprintf(msg, sizeof(msg), "AES-%d %s: file shorter than the IV gives FORMAT, no output", nbytes * 8, name);
		check(dec_fn(dkey, BAD, DEC) == WCR_ERR_FORMAT && !file_exists(DEC), msg);
	}
	else {
		a = aes_slurp(ENC, &na);
		if (a) aes_write(BAD, a, na - 1);
		snprintf(msg, sizeof(msg), "AES-%d %s: truncated ciphertext gives FORMAT, no output", nbytes * 8, name);
		check(a && dec_fn(dkey, BAD, DEC) == WCR_ERR_FORMAT && !file_exists(DEC), msg);
		if (a) aes_write(BAD, a, 16);
		snprintf(msg, sizeof(msg), "AES-%d %s: IV without any block gives FORMAT", nbytes * 8, name);
		check(a && dec_fn(dkey, BAD, DEC) == WCR_ERR_FORMAT && !file_exists(DEC), msg);
		free(a); a = NULL;
	}

	wcr_secure_wipe(raw, sizeof(raw));
	wcr_secure_wipe(&enc, sizeof(enc));
	wcr_secure_wipe(&dec, sizeof(dec));
}

void test_aes(void) {
	unsigned char raw[32], k20[20], forged[32], pt[48], file[16 + 48], iv[16], ecount[16];
	AES_KEY enc, dec;
	unsigned char* a = NULL;
	size_t na;
	unsigned int ctr_num = 0;

	printf("\n== AES (legacy) ==\n");

	test_aes_mode("CBC", M_CBC, wcr_aes_cbc_encrypt_file, wcr_aes_cbc_decrypt_file, WCR_AES_128_BYTES);
	test_aes_mode("CBC", M_CBC, wcr_aes_cbc_encrypt_file, wcr_aes_cbc_decrypt_file, WCR_AES_192_BYTES);
	test_aes_mode("CBC", M_CBC, wcr_aes_cbc_encrypt_file, wcr_aes_cbc_decrypt_file, WCR_AES_256_BYTES);
	test_aes_mode("PCBC", M_PCBC, wcr_aes_pcbc_encrypt_file, wcr_aes_pcbc_decrypt_file, WCR_AES_128_BYTES);
	test_aes_mode("PCBC", M_PCBC, wcr_aes_pcbc_encrypt_file, wcr_aes_pcbc_decrypt_file, WCR_AES_256_BYTES);
	test_aes_mode("CFB", M_CFB, wcr_aes_cfb_encrypt_file, wcr_aes_cfb_decrypt_file, WCR_AES_128_BYTES);
	test_aes_mode("CFB", M_CFB, wcr_aes_cfb_encrypt_file, wcr_aes_cfb_decrypt_file, WCR_AES_256_BYTES);
	test_aes_mode("OFB", M_OFB, wcr_aes_ofb_encrypt_file, wcr_aes_ofb_decrypt_file, WCR_AES_128_BYTES);
	test_aes_mode("OFB", M_OFB, wcr_aes_ofb_encrypt_file, wcr_aes_ofb_decrypt_file, WCR_AES_256_BYTES);
	test_aes_mode("CTR", M_CTR, wcr_aes_ctr_encrypt_file, wcr_aes_ctr_decrypt_file, WCR_AES_128_BYTES);
	test_aes_mode("CTR", M_CTR, wcr_aes_ctr_encrypt_file, wcr_aes_ctr_decrypt_file, WCR_AES_256_BYTES);

	RAND_bytes(raw, sizeof(raw));
	if (wcr_aes_set_key(raw, 32, &enc, &dec) != WCR_OK) {
		check(0, "AES: wcr_aes_set_key for the edge-case tests");
		return;
	}

	/* CTR: the counter carries across all 16 bytes (IV ff..fe, three blocks) */
	memset(iv, 0xFF, sizeof(iv));
	iv[15] = 0xFE;
	memcpy(file, iv, 16);
	RAND_bytes(pt, sizeof(pt));
	memset(ecount, 0, sizeof(ecount));
	CRYPTO_ctr128_encrypt(pt, file + 16, sizeof(pt), &enc, iv, ecount, &ctr_num, (block128_f)AES_encrypt);
	remove(DEC);
	check(aes_write(BAD, file, sizeof(file)) == 0 && wcr_aes_ctr_decrypt_file(&enc, BAD, DEC) == WCR_OK &&
		(a = aes_slurp(DEC, &na)) != NULL && na == sizeof(pt) && memcmp(a, pt, sizeof(pt)) == 0,
		"AES CTR: counter wraps from ff..ff to 00..00 like OpenSSL");
	free(a); a = NULL;

	/* empty plaintext in a stream mode: the file is just the IV, and it decrypts to nothing */
	aes_write(PLAIN, (const unsigned char*)"", 0);
	remove(ENC); remove(DEC);
	check(wcr_aes_ctr_encrypt_file(&enc, PLAIN, ENC) == WCR_OK &&
		(a = aes_slurp(ENC, &na)) != NULL && na == 16 &&
		wcr_aes_ctr_decrypt_file(&enc, ENC, DEC) == WCR_OK && file_exists(DEC),
		"AES CTR: empty file encrypts to the IV only and decrypts to an empty file");
	free(a); a = NULL;

	/* CBC with valid ciphertext but invalid padding inside */
	memset(forged, 'A', sizeof(forged));
	forged[31] = 0x00;
	remove(DEC);
	check(aes_forge_cbc(BAD, &enc, forged, 32) == 0 && wcr_aes_cbc_decrypt_file(&dec, BAD, DEC) == WCR_ERR_FORMAT &&
		!file_exists(DEC), "AES CBC: padding byte 0x00 gives FORMAT, no output");
	forged[31] = 0x11;
	check(aes_forge_cbc(BAD, &enc, forged, 32) == 0 && wcr_aes_cbc_decrypt_file(&dec, BAD, DEC) == WCR_ERR_FORMAT &&
		!file_exists(DEC), "AES CBC: padding byte larger than the block gives FORMAT, no output");
	forged[31] = 0x03; forged[30] = 0x03; forged[29] = 0x02;
	check(aes_forge_cbc(BAD, &enc, forged, 32) == 0 && wcr_aes_cbc_decrypt_file(&dec, BAD, DEC) == WCR_ERR_FORMAT &&
		!file_exists(DEC), "AES CBC: inconsistent padding bytes give FORMAT, no output");
	memset(forged + 16, 0x10, 16);
	check(aes_forge_cbc(BAD, &enc, forged, 32) == 0 && wcr_aes_cbc_decrypt_file(&dec, BAD, DEC) == WCR_OK &&
		(a = aes_slurp(DEC, &na)) != NULL && na == 16 && memcmp(a, forged, 16) == 0,
		"AES CBC: a full padding block is accepted and removed");
	free(a); a = NULL;
	remove(DEC);

	/* errors */
	aes_write(PLAIN, (const unsigned char*)"some data", 9);
	check(wcr_aes_cbc_encrypt_file(&enc, "wc_test_missing_file", ENC) == WCR_ERR_NOT_FOUND &&
		wcr_aes_ctr_encrypt_file(&enc, "wc_test_missing_file", ENC) == WCR_ERR_NOT_FOUND,
		"AES encrypt: missing input gives NOT_FOUND");
	check(wcr_aes_cbc_decrypt_file(&dec, "wc_test_missing_file", DEC) == WCR_ERR_NOT_FOUND &&
		wcr_aes_ofb_decrypt_file(&enc, "wc_test_missing_file", DEC) == WCR_ERR_NOT_FOUND && !file_exists(DEC),
		"AES decrypt: missing input gives NOT_FOUND, no output");
	check(wcr_aes_cfb_encrypt_file(&enc, PLAIN, "wc_test_no_such_dir/out.bin") == WCR_ERR_IO,
		"AES encrypt: output in a missing folder gives IO");
	check(wcr_aes_cbc_encrypt_file(NULL, PLAIN, ENC) == WCR_ERR_ARGS &&
		wcr_aes_pcbc_encrypt_file(&enc, NULL, ENC) == WCR_ERR_ARGS &&
		wcr_aes_ctr_encrypt_file(&enc, PLAIN, NULL) == WCR_ERR_ARGS &&
		wcr_aes_cbc_decrypt_file(NULL, ENC, DEC) == WCR_ERR_ARGS &&
		wcr_aes_ofb_decrypt_file(&enc, NULL, DEC) == WCR_ERR_ARGS &&
		wcr_aes_cfb_decrypt_file(&enc, ENC, NULL) == WCR_ERR_ARGS,
		"AES: NULL schedule or paths give ARGS");

	/* key schedules */
	RAND_bytes(k20, sizeof(k20));
	check(wcr_aes_set_key(k20, sizeof(k20), &enc, NULL) == WCR_ERR_ARGS, "AES: a 20-byte key gives ARGS");
	check(wcr_aes_set_key(NULL, WCR_AES_128_BYTES, &enc, NULL) == WCR_ERR_ARGS, "AES: a NULL key gives ARGS");
	check(wcr_aes_set_key(raw, WCR_AES_128_BYTES, NULL, NULL) == WCR_ERR_ARGS,
		"AES: NULL enc and dec gives ARGS");
	check(wcr_aes_set_key(raw, WCR_AES_128_BYTES, &enc, NULL) == WCR_OK &&
		wcr_aes_set_key(raw, WCR_AES_128_BYTES, NULL, &dec) == WCR_OK,
		"AES: only enc or only dec is accepted");

	remove(PLAIN); remove(ENC); remove(DEC); remove(BAD);
	wcr_secure_wipe(raw, sizeof(raw));
	wcr_secure_wipe(&enc, sizeof(enc));
	wcr_secure_wipe(&dec, sizeof(dec));
}
