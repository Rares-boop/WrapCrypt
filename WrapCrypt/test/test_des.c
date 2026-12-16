/* wrapcrypt smoke test: DES-CBC (legacy). */
#include "test_util.h"

/* Reads a whole file into a new buffer. Caller frees. */
static unsigned char* des_slurp(const char* path, size_t* len) {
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

static int des_write(const char* path, const unsigned char* data, size_t len) {
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
	return fclose(f) == 0 ? 0 : -1;
}

/*
 * Reference decryption with OpenSSL's own DES_ncbc_encrypt, independent of the
 * hand-written CBC loop: IV (8 bytes) || ciphertext, then PKCS#7.
 * Returns 0 and the plaintext on success.
 */
static int des_ref_decrypt(const char* path, DES_key_schedule* ks, unsigned char** pt, size_t* pt_len) {
	size_t n, clen, k;
	unsigned char* b = des_slurp(path, &n);
	DES_cblock iv;
	unsigned char pad;
	int rc = -1;

	*pt = NULL;
	*pt_len = 0;
	if (!b || n < 16 || (n - 8) % 8 != 0) goto done;
	clen = n - 8;
	*pt = (unsigned char*)malloc(clen);
	if (!*pt) goto done;
	memcpy(iv, b, 8);
	DES_ncbc_encrypt(b + 8, *pt, (long)clen, ks, &iv, DES_DECRYPT);
	pad = (*pt)[clen - 1];
	if (pad < 1 || pad > 8) goto done;
	for (k = clen - pad; k < clen; k++) if ((*pt)[k] != pad) goto done;
	*pt_len = clen - pad;
	rc = 0;

done:
	free(b);
	return rc;
}

/* Builds IV || DES-CBC(pt) with OpenSSL, so the padding inside can be chosen freely. */
static int des_forge(const char* path, DES_key_schedule* ks, const unsigned char* pt, size_t len) {
	unsigned char buf[8 + 64];
	DES_cblock iv;
	if (len == 0 || len % 8 != 0 || len > 64) return -1;
	if (RAND_bytes(buf, 8) != 1) return -1;
	memcpy(iv, buf, 8);
	DES_ncbc_encrypt(pt, buf + 8, (long)len, ks, &iv, DES_ENCRYPT);
	return des_write(path, buf, 8 + len);
}

void test_des(void) {
	static const size_t sizes[] = { 0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 4095, 4096, 4097, 100003 };
	DES_cblock key;
	DES_key_schedule ks;
	DES_cblock key2;
	DES_key_schedule ks2;
	unsigned char* plain = NULL;
	unsigned char* a = NULL;
	unsigned char* ref = NULL;
	size_t i, na, nref, ne;
	int rc, rt_ok = 1, ref_ok = 1, size_ok = 1, rand_ok = 1;
	unsigned char forged[16];
	unsigned char* e1 = NULL;
	unsigned char* e2 = NULL;
	size_t n1, n2;

	printf("\n== DES (legacy) ==\n");

	/* ---------- key ---------- */
	check(wcr_des_set_key(&key, &ks) == WCR_OK, "DES: wcr_des_set_key generates a key");
	check(DES_check_key_parity(&key) == 1 && DES_is_weak_key(&key) == 0,
		"DES: the key has odd parity and is not weak");
	check(wcr_des_set_key(NULL, &ks2) == WCR_ERR_ARGS && wcr_des_set_key(&key2, NULL) == WCR_ERR_ARGS,
		"DES: wcr_des_set_key rejects NULL arguments");

	/* ---------- round trip and reference decryption, sizes around the 8-byte block ---------- */
	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		plain = (unsigned char*)malloc(sizes[i] + 1);
		if (!plain || RAND_bytes(plain, (int)sizes[i] + 1) != 1 || des_write(PLAIN, plain, sizes[i]) != 0) {
			rt_ok = ref_ok = size_ok = 0;
			free(plain); plain = NULL;
			continue;
		}
		remove(ENC); remove(DEC);

		rc = wcr_des_cbc_encrypt_file(&ks, PLAIN, ENC);

		/* IV + whole blocks, always 1..8 bytes of padding */
		a = des_slurp(ENC, &ne);
		if (rc != WCR_OK || !a || ne != 8 + (sizes[i] / 8 + 1) * 8) size_ok = 0;
		free(a); a = NULL;

		/* OpenSSL's CBC decrypts what the hand-written loop encrypted */
		if (rc != WCR_OK || des_ref_decrypt(ENC, &ks, &ref, &nref) != 0 ||
			nref != sizes[i] || (nref && memcmp(ref, plain, nref) != 0)) ref_ok = 0;
		free(ref); ref = NULL;

		if (rc == WCR_OK) rc = wcr_des_cbc_decrypt_file(&ks, ENC, DEC);
		a = des_slurp(DEC, &na);
		if (rc != WCR_OK || !a || na != sizes[i] || (na && memcmp(a, plain, na) != 0)) {
			printf("       round trip failed at %u bytes (rc %d)\n", (unsigned)sizes[i], rc);
			rt_ok = 0;
		}
		free(a); a = NULL;
		free(plain); plain = NULL;
	}
	check(size_ok, "DES: output is IV + whole blocks with 1..8 bytes of PKCS#7 padding");
	check(ref_ok, "DES: OpenSSL's DES_ncbc_encrypt decrypts the hand-written CBC");
	check(rt_ok, "DES: round trip on every size around the block");

	/* same key and plaintext twice: different IV, different file */
	des_write(PLAIN, (const unsigned char*)"same plaintext, same key", 24);
	remove(ENC); remove(DEC);
	rc = wcr_des_cbc_encrypt_file(&ks, PLAIN, ENC);
	e1 = des_slurp(ENC, &n1);
	remove(ENC);
	rc |= wcr_des_cbc_encrypt_file(&ks, PLAIN, ENC);
	e2 = des_slurp(ENC, &n2);
	if (rc != WCR_OK || !e1 || !e2 || n1 != n2 || memcmp(e1, e2, 8) == 0 || memcmp(e1, e2, n1) == 0) rand_ok = 0;
	check(rand_ok, "DES: encrypting twice gives a different IV and a different file");
	free(e1); free(e2);

	/* ---------- malformed input ---------- */
	/* truncated: length not IV + whole blocks */
	a = des_slurp(ENC, &na);
	if (a) des_write(BAD, a, na - 1);
	remove(DEC);
	check(wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_ERR_FORMAT && !file_exists(DEC),
		"DES: truncated ciphertext gives FORMAT and no output");
	/* only the IV, no block */
	if (a) des_write(BAD, a, 8);
	check(wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_ERR_FORMAT && !file_exists(DEC),
		"DES: IV without any block gives FORMAT");
	des_write(BAD, (const unsigned char*)"", 0);
	check(wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_ERR_FORMAT && !file_exists(DEC),
		"DES: empty file gives FORMAT");
	free(a); a = NULL;

	/* valid CBC, invalid padding inside: last byte 0x00, 0x09 (> block), 0x03 with wrong bytes before */
	memset(forged, 'A', sizeof(forged));
	forged[15] = 0x00;
	check(des_forge(BAD, &ks, forged, 16) == 0 && wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_ERR_FORMAT &&
		!file_exists(DEC), "DES: padding byte 0x00 gives FORMAT and no output");
	forged[15] = 0x09;
	check(des_forge(BAD, &ks, forged, 16) == 0 && wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_ERR_FORMAT &&
		!file_exists(DEC), "DES: padding byte larger than the block gives FORMAT and no output");
	forged[15] = 0x03; forged[14] = 0x03; forged[13] = 0x02;
	check(des_forge(BAD, &ks, forged, 16) == 0 && wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_ERR_FORMAT &&
		!file_exists(DEC), "DES: inconsistent padding bytes give FORMAT and no output");
	/* a full block of padding (8 x 0x08) is valid and decrypts to the first block only */
	memset(forged + 8, 0x08, 8);
	check(des_forge(BAD, &ks, forged, 16) == 0 && wcr_des_cbc_decrypt_file(&ks, BAD, DEC) == WCR_OK &&
		(a = des_slurp(DEC, &na)) != NULL && na == 8 && memcmp(a, forged, 8) == 0,
		"DES: a full padding block is accepted and removed");
	free(a); a = NULL;
	remove(DEC);

	/* ---------- errors ---------- */
	check(wcr_des_cbc_encrypt_file(&ks, "wc_test_missing_file", ENC) == WCR_ERR_NOT_FOUND,
		"DES encrypt: missing input gives NOT_FOUND");
	check(wcr_des_cbc_decrypt_file(&ks, "wc_test_missing_file", DEC) == WCR_ERR_NOT_FOUND && !file_exists(DEC),
		"DES decrypt: missing input gives NOT_FOUND and no output");
	check(wcr_des_cbc_encrypt_file(&ks, PLAIN, "wc_test_no_such_dir/out.bin") == WCR_ERR_IO,
		"DES encrypt: output in a missing folder gives IO");
	check(wcr_des_cbc_encrypt_file(NULL, PLAIN, ENC) == WCR_ERR_ARGS &&
		wcr_des_cbc_encrypt_file(&ks, NULL, ENC) == WCR_ERR_ARGS &&
		wcr_des_cbc_encrypt_file(&ks, PLAIN, NULL) == WCR_ERR_ARGS,
		"DES encrypt: NULL schedule or paths give ARGS");
	check(wcr_des_cbc_decrypt_file(NULL, ENC, DEC) == WCR_ERR_ARGS &&
		wcr_des_cbc_decrypt_file(&ks, NULL, DEC) == WCR_ERR_ARGS &&
		wcr_des_cbc_decrypt_file(&ks, ENC, NULL) == WCR_ERR_ARGS,
		"DES decrypt: NULL schedule or paths give ARGS");

	remove(PLAIN); remove(ENC); remove(DEC); remove(BAD);
	wcr_secure_wipe(&key, sizeof(key));
	wcr_secure_wipe(&ks, sizeof(ks));
}
