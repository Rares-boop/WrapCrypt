/* wrapcrypt smoke test: engine (wcr_encrypt_file). */
#include "test_util.h"
#include <wrapcrypt/engine.h>
#include <openssl/aes.h>
#include <openssl/modes.h>
#include <openssl/crypto.h>

#define ENG_PLAIN  "wc_test_eng_plain.bin"
#define ENG_OUT    "wc_test_eng_out.bin"
#define ENG_OUT2   "wc_test_eng_out2.bin"
#define ENG_BAD    "wc_test_eng_bad.bin"
#define ENG_HDR    41          /* header length for a key-encrypted file */

/* Reads a whole file into a new buffer. Caller frees. */
static unsigned char* eng_slurp(const char* path, size_t* len) {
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

/*
 * Reference decryptor, written from the format in engine_int.h and independent
 * of the engine code: HKDF for the keys, HMAC over header || ciphertext, then
 * AES-CTR (CRYPTO_ctr128_encrypt), AES-CFB (AES_cfb128_encrypt), AES-OFB (AES_ofb128_encrypt),
 * AES-CBC (AES_cbc_encrypt) or AES-PCBC (textbook loop), the last two with PKCS#7.
 * Returns 0 on success, 1 on a format error, 2 on a bad tag.
 */
static int eng_ref_decrypt_any(const char* path, const unsigned char* key, size_t key_len,
	const char* password, unsigned char** pt, size_t* pt_len, int* mac_alg) {
	static const char info_enc[] = "wrapcrypt file v1 enc";
	static const char info_mac[] = "wrapcrypt file v1 mac";
	unsigned char k_enc[32], k_mac[32], tag[WCR_HASH_MAX_SIZE], ecount[16], iv[16];
	unsigned char pkey[32];
	unsigned int num = 0, iterations = 0;
	AES_KEY aes;
	size_t n, tlen, clen, hdr, pos;
	unsigned char* b = eng_slurp(path, &n);
	int rc = 1;

	*pt = NULL;
	*pt_len = 0;
	if (!b || n < ENG_HDR || memcmp(b, "WCRF", 4) != 0 || b[4] != 1 || b[5] != WCR_CIPHER_AES ||
		b[6] > WCR_MODE_PCBC || b[8] > 1 || (b[8] == 1) != (password != NULL)) goto done;

	*mac_alg = b[7];
	pos = 9;
	if (b[8] == 1) {
		iterations = ((unsigned)b[9] << 24) | ((unsigned)b[10] << 16) | ((unsigned)b[11] << 8) | b[12];
		pos = 13;
	}
	hdr = pos + 32;
	tlen = wcr_hash_size((wcr_hash_alg)b[7]);
	if (tlen == 0 || n < hdr + tlen) goto done;

	if (password) {
		if (wcr_pbkdf2((wcr_hash_alg)b[7], password, strlen(password), b + pos, 16, iterations, pkey, 32) != 0) goto done;
		key = pkey;
		key_len = 32;
	}

	if (wcr_hkdf((wcr_hash_alg)b[7], b + pos, 16, key, key_len,
		(const unsigned char*)info_enc, strlen(info_enc), k_enc, 32) != 0 ||
		wcr_hkdf((wcr_hash_alg)b[7], b + pos, 16, key, key_len,
			(const unsigned char*)info_mac, strlen(info_mac), k_mac, 32) != 0 ||
		wcr_hmac((wcr_hash_alg)b[7], k_mac, 32, b, n - tlen, tag) != 0) goto done;

	if (CRYPTO_memcmp(tag, b + n - tlen, tlen) != 0) { rc = 2; goto done; }

	clen = n - tlen - hdr;
	*pt = (unsigned char*)malloc(clen + 1);
	if (!*pt) goto done;
	memcpy(iv, b + pos + 16, 16);
	if (b[6] == WCR_MODE_CTR) {
		memset(ecount, 0, sizeof(ecount));
		AES_set_encrypt_key(k_enc, 256, &aes);
		CRYPTO_ctr128_encrypt(b + hdr, *pt, clen, &aes, iv, ecount, &num, (block128_f)AES_encrypt);
		*pt_len = clen;
	}
	else if (b[6] == WCR_MODE_CFB) {
		int cfb_num = 0;
		AES_set_encrypt_key(k_enc, 256, &aes);
		AES_cfb128_encrypt(b + hdr, *pt, clen, &aes, iv, &cfb_num, AES_DECRYPT);
		*pt_len = clen;
	}
	else if (b[6] == WCR_MODE_OFB) {
		int ofb_num = 0;
		AES_set_encrypt_key(k_enc, 256, &aes);
		AES_ofb128_encrypt(b + hdr, *pt, clen, &aes, iv, &ofb_num);
		*pt_len = clen;
	}
	else {
		/* CBC (OpenSSL's AES_cbc_encrypt) or PCBC (textbook loop), then PKCS#7 */
		unsigned char pad;
		size_t k;
		if (clen == 0 || clen % 16 != 0) goto done;
		AES_set_decrypt_key(k_enc, 256, &aes);
		if (b[6] == WCR_MODE_CBC) {
			AES_cbc_encrypt(b + hdr, *pt, clen, &aes, iv, AES_DECRYPT);
		}
		else {
			unsigned char d[16];
			size_t q;
			for (k = 0; k < clen; k += 16) {
				AES_decrypt(b + hdr + k, d, &aes);
				for (q = 0; q < 16; q++) {
					(*pt)[k + q] = d[q] ^ iv[q];
					iv[q] = (*pt)[k + q] ^ b[hdr + k + q];
				}
			}
		}
		pad = (*pt)[clen - 1];
		if (pad < 1 || pad > 16) goto done;
		for (k = clen - pad; k < clen; k++) if ((*pt)[k] != pad) goto done;
		*pt_len = clen - pad;
	}
	rc = 0;

done:
	wcr_secure_wipe(pkey, sizeof(pkey));
	wcr_secure_wipe(k_enc, sizeof(k_enc));
	wcr_secure_wipe(k_mac, sizeof(k_mac));
	wcr_secure_wipe(&aes, sizeof(aes));
	free(b);
	return rc;
}

static int eng_ref_decrypt(const char* path, const unsigned char* key, size_t key_len,
	unsigned char** pt, size_t* pt_len, int* mac_alg) {
	return eng_ref_decrypt_any(path, key, key_len, NULL, pt, pt_len, mac_alg);
}

/* Writes a file and flips one bit at offset; returns 0 on success. */
static int eng_flip(const char* path, size_t offset) {
	size_t n;
	unsigned char* b = eng_slurp(path, &n);
	FILE* f;
	if (!b || offset >= n) { free(b); return -1; }
	b[offset] ^= 0x01;
	f = fopen(path, "wb");
	if (!f) { free(b); return -1; }
	fwrite(b, 1, n, f);
	fclose(f);
	free(b);
	return 0;
}

void test_engine(void) {
	static const wcr_hash_alg algs[] = { WCR_HASH_SHA256, WCR_HASH_SHA384, WCR_HASH_SHA512 };
	static const wcr_aes_mode modes[] = { WCR_MODE_CTR, WCR_MODE_CBC, WCR_MODE_CFB, WCR_MODE_OFB, WCR_MODE_PCBC };
	static const char* mode_names[] = { "CTR", "CBC", "CFB", "OFB", "PCBC" };
	static const size_t sizes[] = { 0, 1, 15, 16, 17, 65535, 65536, 65537, 200123 };
	size_t m;
	unsigned char key[32];
	unsigned char* plain = NULL;
	unsigned char* dec = NULL;
	unsigned char* a = NULL;
	unsigned char* b = NULL;
	size_t dec_len, na, nb, i, j;
	wcr_file_opts opts;
	int alg, all_ok = 1, rc;
	char msg[160];
	FILE* f;

	printf("\n== engine ==\n");

	RAND_bytes(key, sizeof(key));

	/* encryption checked by the reference decryptor: 5 modes x 3 MAC hashes x sizes around 64 KB */
	for (m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
		all_ok = 1;
		for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
			for (j = 0; j < sizeof(sizes) / sizeof(sizes[0]); j++) {
				plain = (unsigned char*)malloc(sizes[j] + 1);
				if (!plain || RAND_bytes(plain, (int)sizes[j] + 1) != 1) { all_ok = 0; free(plain); plain = NULL; continue; }
				f = fopen(ENG_PLAIN, "wb");
				if (f) { fwrite(plain, 1, sizes[j], f); fclose(f); }
				remove(ENG_OUT);

				wcr_file_opts_init(&opts);
				opts.mode = modes[m];
				opts.mac_alg = algs[i];
				rc = wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT);
				if (rc != WCR_OK || eng_ref_decrypt(ENG_OUT, key, sizeof(key), &dec, &dec_len, &alg) != 0 ||
					dec_len != sizes[j] || (sizes[j] && memcmp(dec, plain, sizes[j]) != 0) || alg != (int)algs[i]) {
					snprintf(msg, sizeof(msg), "engine: %s encryption failed (hash %u, %u bytes, rc %d)",
						mode_names[m], (unsigned)i, (unsigned)sizes[j], rc);
					check(0, msg);
					all_ok = 0;
				}
				free(dec); dec = NULL;
				free(plain); plain = NULL;
			}
		}
		snprintf(msg, sizeof(msg), "engine: %s, 27 files (SHA-256/384/512 x 9 sizes) decrypt with the reference decryptor",
			mode_names[m]);
		check(all_ok, msg);
	}

	/* defaults */
	remove(ENG_OUT);
	rc = wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, ENG_OUT);
	check(rc == WCR_OK && eng_ref_decrypt(ENG_OUT, key, sizeof(key), &dec, &dec_len, &alg) == 0 &&
		alg == WCR_HASH_SHA256, "engine: NULL opts uses the defaults (CTR, SHA-256)");
	free(dec); dec = NULL;

	/* tampering anywhere breaks the tag */
	check(eng_flip(ENG_OUT, 10) == 0 && eng_ref_decrypt(ENG_OUT, key, sizeof(key), &dec, &dec_len, &alg) == 2,
		"engine: a flipped bit in the header (salt) breaks the tag");
	free(dec); dec = NULL;
	remove(ENG_OUT);
	rc = wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, ENG_OUT);
	check(rc == WCR_OK && eng_flip(ENG_OUT, ENG_HDR + 5) == 0 && eng_ref_decrypt(ENG_OUT, key, sizeof(key), &dec, &dec_len, &alg) == 2,
		"engine: a flipped bit in the ciphertext breaks the tag");
	free(dec); dec = NULL;

	/* same key + same plaintext twice: different files (per-file salt and IV) */
	remove(ENG_OUT); remove(ENG_OUT2);
	rc = wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, ENG_OUT);
	rc |= wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, ENG_OUT2);
	a = eng_slurp(ENG_OUT, &na);
	b = eng_slurp(ENG_OUT2, &nb);
	check(rc == WCR_OK && a && b && na == nb && na > ENG_HDR + 32 &&
		memcmp(a + ENG_HDR, b + ENG_HDR, na - ENG_HDR - 32) != 0,
		"engine: encrypting the same file twice gives different ciphertext");
	free(a); free(b); a = b = NULL;

	/* an existing output is refused and left untouched, no .tmp left behind */
	f = fopen(ENG_OUT2, "wb");
	if (f) { fwrite("KEEP", 1, 4, f); fclose(f); }
	rc = wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, ENG_OUT2);
	a = eng_slurp(ENG_OUT2, &na);
	check(rc == WCR_ERR_EXISTS && a && na == 4 && memcmp(a, "KEEP", 4) == 0 && !file_exists(ENG_OUT2 ".tmp"),
		"engine: an existing out_path gives WCR_ERR_EXISTS and is left untouched");
	free(a); a = NULL;

	/* missing input: no output, no .tmp */
	remove(ENG_OUT);
	rc = wcr_encrypt_file(NULL, key, sizeof(key), "wc_test_missing_file", ENG_OUT);
	check(rc == WCR_ERR_NOT_FOUND && !file_exists(ENG_OUT) && !file_exists(ENG_OUT ".tmp"),
		"engine: a missing input gives WCR_ERR_NOT_FOUND and creates nothing");

	/* output folder does not exist: IO, not EXISTS */
	rc = wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, "wc_test_no_such_dir/out.bin");
	check(rc == WCR_ERR_IO, "engine: an output in a missing folder gives WCR_ERR_IO");

	/* invalid options and arguments are rejected before anything is written */
	wcr_file_opts_init(&opts); opts.mode = (wcr_aes_mode)(WCR_MODE_PCBC + 1);
	rc = wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT);
	check(rc == WCR_ERR_ARGS && !file_exists(ENG_OUT), "engine: an unknown mode is rejected");

	wcr_file_opts_init(&opts); opts.mac_alg = WCR_HASH_MD5;
	check(wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS,
		"engine: a MAC hash outside the allowlist is rejected (MD5)");

	wcr_file_opts_init(&opts); opts.size = 0;
	check(wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS,
		"engine: opts with a wrong size field are rejected");

	wcr_file_opts_init(&opts); opts.cipher = (wcr_cipher)7;
	check(wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS,
		"engine: an unknown cipher is rejected");

	check(wcr_encrypt_file(NULL, key, 20, ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS &&
		wcr_encrypt_file(NULL, NULL, 32, ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS &&
		wcr_encrypt_file(NULL, key, sizeof(key), NULL, ENG_OUT) == WCR_ERR_ARGS &&
		wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, NULL) == WCR_ERR_ARGS,
		"engine: bad key length, NULL key and NULL paths are rejected");

	check(!file_exists(ENG_OUT), "engine: no output was created by any rejected call");

	/* ---- password ---- */
	f = fopen(ENG_PLAIN, "wb");
	if (f) { fwrite("secret data for the password test", 1, 33, f); fclose(f); }
	remove(ENG_OUT);
	wcr_file_opts_init(&opts);
	opts.iterations = 100000;   /* the minimum, to keep the test fast */
	rc = wcr_encrypt_file_password(&opts, "correct horse", ENG_PLAIN, ENG_OUT);
	check(rc == WCR_OK && eng_ref_decrypt_any(ENG_OUT, NULL, 0, "correct horse", &dec, &dec_len, &alg) == 0 &&
		dec_len == 33 && memcmp(dec, "secret data for the password test", 33) == 0,
		"engine: password file decrypts with the reference decryptor (PBKDF2 + HKDF)");
	free(dec); dec = NULL;

	a = eng_slurp(ENG_OUT, &na);
	check(a && na > 13 && a[8] == 1 &&
		(((unsigned)a[9] << 24) | ((unsigned)a[10] << 16) | ((unsigned)a[11] << 8) | a[12]) == 100000,
		"engine: password header has key_type 1 and the iteration count, big-endian");
	free(a); a = NULL;

	check(eng_ref_decrypt_any(ENG_OUT, NULL, 0, "wrong horse", &dec, &dec_len, &alg) == 2,
		"engine: a wrong password breaks the tag");
	free(dec); dec = NULL;

	remove(ENG_OUT);
	wcr_file_opts_init(&opts); opts.iterations = 1000;
	check(wcr_encrypt_file_password(&opts, "pw", ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS && !file_exists(ENG_OUT),
		"engine: password iterations below the minimum are rejected");
	check(wcr_encrypt_file_password(NULL, NULL, ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS &&
		wcr_encrypt_file_password(NULL, "", ENG_PLAIN, ENG_OUT) == WCR_ERR_ARGS && !file_exists(ENG_OUT),
		"engine: NULL or empty password is rejected");


	/* ---- decryption through the library ---- */
	{
		static const size_t dsizes[] = { 0, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65,
			65519, 65520, 65535, 65536, 65537, 131072, 200123 };
		unsigned char key2[32];
		unsigned char* tampered = NULL;
		size_t k, tn;
		int dec_ok = 1, flip_ok = 1, trunc_ok = 1;

		/* round trip: 5 modes x 3 MAC hashes x sizes around the block, the tag and the 64 KB chunk */
		for (m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
			dec_ok = 1;
			for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
				for (j = 0; j < sizeof(dsizes) / sizeof(dsizes[0]); j++) {
					plain = (unsigned char*)malloc(dsizes[j] + 1);
					if (!plain || RAND_bytes(plain, (int)dsizes[j] + 1) != 1) { dec_ok = 0; free(plain); plain = NULL; continue; }
					f = fopen(ENG_PLAIN, "wb");
					if (f) { fwrite(plain, 1, dsizes[j], f); fclose(f); }
					remove(ENG_OUT); remove(ENG_OUT2);
					wcr_file_opts_init(&opts);
					opts.mode = modes[m];
					opts.mac_alg = algs[i];
					rc = wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT);
					if (rc == WCR_OK) rc = wcr_decrypt_file(key, sizeof(key), ENG_OUT, ENG_OUT2);
					a = eng_slurp(ENG_OUT2, &na);
					if (rc != WCR_OK || !a || na != dsizes[j] || (na && memcmp(a, plain, na) != 0)) {
						snprintf(msg, sizeof(msg), "engine: %s decrypt round trip failed (hash %u, %u bytes, rc %d)",
							mode_names[m], (unsigned)i, (unsigned)dsizes[j], rc);
						check(0, msg);
						dec_ok = 0;
					}
					free(a); a = NULL;
					free(plain); plain = NULL;
				}
			}
			snprintf(msg, sizeof(msg), "engine: %s, wcr_decrypt_file gives the original back (3 hashes x 19 sizes)",
				mode_names[m]);
			check(dec_ok, msg);
		}

		/* every single bit flipped, every truncation: always rejected, never any output (all modes) */
		for (m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
			flip_ok = 1;
			trunc_ok = 1;
			f = fopen(ENG_PLAIN, "wb");
			if (f) { fwrite("a short message for the bit flip test", 1, 37, f); fclose(f); }
			remove(ENG_OUT);
			wcr_file_opts_init(&opts);
			opts.mode = modes[m];
			rc = wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT);
			free(b);
			b = eng_slurp(ENG_OUT, &nb);
			free(tampered);
			tampered = b ? (unsigned char*)malloc(nb) : NULL;
			if (rc != WCR_OK || !b || !tampered) flip_ok = 0;
			for (k = 0; flip_ok && k < nb * 8; k++) {
				memcpy(tampered, b, nb);
				tampered[k / 8] ^= (unsigned char)(1u << (k % 8));
				f = fopen(ENG_BAD, "wb");
				if (f) { fwrite(tampered, 1, nb, f); fclose(f); }
				remove(ENG_OUT2);
				if (wcr_decrypt_file(key, sizeof(key), ENG_BAD, ENG_OUT2) >= 0 ||
					file_exists(ENG_OUT2) || file_exists(ENG_OUT2 ".tmp")) flip_ok = 0;
			}
			snprintf(msg, sizeof(msg), "engine: %s, every single flipped bit (header, ciphertext, tag) is rejected, no output",
				mode_names[m]);
			check(flip_ok, msg);

			for (tn = 0; b && tn < nb; tn++) {
				f = fopen(ENG_BAD, "wb");
				if (f) { fwrite(b, 1, tn, f); fclose(f); }
				remove(ENG_OUT2);
				rc = wcr_decrypt_file(key, sizeof(key), ENG_BAD, ENG_OUT2);
				if ((rc != WCR_ERR_FORMAT && rc != WCR_ERR_AUTH) || file_exists(ENG_OUT2)) trunc_ok = 0;
			}
			snprintf(msg, sizeof(msg), "engine: %s, every truncation is rejected (FORMAT or AUTH), no output",
				mode_names[m]);
			check(trunc_ok, msg);
		}

		/* bytes appended after the tag (b is the last file from the loop above) */
		if (b) {
			f = fopen(ENG_BAD, "wb");
			if (f) { fwrite(b, 1, nb, f); fwrite("XX", 1, 2, f); fclose(f); }
		}
		remove(ENG_OUT2);
		rc = wcr_decrypt_file(key, sizeof(key), ENG_BAD, ENG_OUT2);
		check((rc == WCR_ERR_AUTH || rc == WCR_ERR_FORMAT) && !file_exists(ENG_OUT2),
			"engine: bytes appended after the tag are rejected");
		free(tampered);
		free(b); b = NULL;

		/* wrong key */
		memcpy(key2, key, sizeof(key2));
		key2[0] ^= 0x01;
		remove(ENG_OUT2);
		check(wcr_decrypt_file(key2, sizeof(key2), ENG_OUT, ENG_OUT2) == WCR_ERR_AUTH &&
			!file_exists(ENG_OUT2) && !file_exists(ENG_OUT2 ".tmp"),
			"engine: a wrong key gives WCR_ERR_AUTH and no output");
		wcr_secure_wipe(key2, sizeof(key2));

		/* existing output */
		f = fopen(ENG_OUT2, "wb");
		if (f) { fwrite("KEEP", 1, 4, f); fclose(f); }
		rc = wcr_decrypt_file(key, sizeof(key), ENG_OUT, ENG_OUT2);
		a = eng_slurp(ENG_OUT2, &na);
		check(rc == WCR_ERR_EXISTS && a && na == 4 && memcmp(a, "KEEP", 4) == 0,
			"engine: decrypting onto an existing file gives WCR_ERR_EXISTS, file untouched");
		free(a); a = NULL;

		/* not a wrapcrypt file, missing file, bad arguments */
		f = fopen(ENG_BAD, "wb");
		if (f) { fwrite("this is not an encrypted file at all, just text", 1, 47, f); fclose(f); }
		remove(ENG_OUT2);
		check(wcr_decrypt_file(key, sizeof(key), ENG_BAD, ENG_OUT2) == WCR_ERR_FORMAT,
			"engine: a non-wrapcrypt file gives WCR_ERR_FORMAT");
		check(wcr_decrypt_file(key, sizeof(key), "wc_test_missing_file", ENG_OUT2) == WCR_ERR_NOT_FOUND,
			"engine: a missing input gives WCR_ERR_NOT_FOUND");
		check(wcr_decrypt_file(NULL, 32, ENG_OUT, ENG_OUT2) == WCR_ERR_ARGS &&
			wcr_decrypt_file(key, 20, ENG_OUT, ENG_OUT2) == WCR_ERR_ARGS &&
			wcr_decrypt_file(key, sizeof(key), NULL, ENG_OUT2) == WCR_ERR_ARGS &&
			wcr_decrypt_file(key, sizeof(key), ENG_OUT, NULL) == WCR_ERR_ARGS,
			"engine: decrypt rejects NULL key, bad key length and NULL paths");

		/* CBC: a file with a valid tag but invalid padding must still be rejected */
		{
			static const char info_enc[] = "wrapcrypt file v1 enc";
			static const char info_mac[] = "wrapcrypt file v1 mac";
			static const unsigned char bad_pads[] = { 0x00, 0x11, 0x05 };
			unsigned char k_enc[32], k_mac[32], iv[16], pt[32], forged[ENG_HDR + 32 + 32];
			AES_KEY aes;
			int pad_ok = 1;

			f = fopen(ENG_PLAIN, "wb");
			if (f) { fwrite("x", 1, 1, f); fclose(f); }
			remove(ENG_OUT);
			wcr_file_opts_init(&opts);
			opts.mode = WCR_MODE_CBC;
			rc = wcr_encrypt_file(&opts, key, sizeof(key), ENG_PLAIN, ENG_OUT);
			free(b);
			b = eng_slurp(ENG_OUT, &nb);
			if (rc != WCR_OK || !b || nb < ENG_HDR ||
				wcr_hkdf(WCR_HASH_SHA256, b + 9, 16, key, sizeof(key),
					(const unsigned char*)info_enc, strlen(info_enc), k_enc, 32) != 0 ||
				wcr_hkdf(WCR_HASH_SHA256, b + 9, 16, key, sizeof(key),
					(const unsigned char*)info_mac, strlen(info_mac), k_mac, 32) != 0) pad_ok = 0;

			/* last byte 0x00 (invalid), 0x11 (> block), 0x05 with the bytes before it not 0x05 */
			for (k = 0; pad_ok && k < sizeof(bad_pads); k++) {
				memset(pt, 'A', sizeof(pt));
				pt[31] = bad_pads[k];
				memcpy(iv, b + 25, 16);
				AES_set_encrypt_key(k_enc, 256, &aes);
				memcpy(forged, b, ENG_HDR);
				AES_cbc_encrypt(pt, forged + ENG_HDR, sizeof(pt), &aes, iv, AES_ENCRYPT);
				if (wcr_hmac(WCR_HASH_SHA256, k_mac, 32, forged, ENG_HDR + 32, forged + ENG_HDR + 32) != 0) { pad_ok = 0; break; }
				f = fopen(ENG_BAD, "wb");
				if (f) { fwrite(forged, 1, sizeof(forged), f); fclose(f); }
				remove(ENG_OUT2);
				if (wcr_decrypt_file(key, sizeof(key), ENG_BAD, ENG_OUT2) != WCR_ERR_FORMAT ||
					file_exists(ENG_OUT2) || file_exists(ENG_OUT2 ".tmp")) pad_ok = 0;
			}
			check(pad_ok, "engine: CBC with a valid tag but invalid padding gives WCR_ERR_FORMAT, no output");

			wcr_secure_wipe(k_enc, sizeof(k_enc));
			wcr_secure_wipe(k_mac, sizeof(k_mac));
			wcr_secure_wipe(&aes, sizeof(aes));
			wcr_secure_wipe(pt, sizeof(pt));
			free(b); b = NULL;
		}

		/* CBC + password */
		f = fopen(ENG_PLAIN, "wb");
		if (f) { fwrite("secret data for the password test", 1, 33, f); fclose(f); }
		remove(ENG_OUT); remove(ENG_OUT2);
		wcr_file_opts_init(&opts);
		opts.mode = WCR_MODE_CBC;
		opts.iterations = 100000;
		rc = wcr_encrypt_file_password(&opts, "correct horse", ENG_PLAIN, ENG_OUT);
		if (rc == WCR_OK) rc = wcr_decrypt_file_password("correct horse", ENG_OUT, ENG_OUT2);
		a = eng_slurp(ENG_OUT2, &na);
		check(rc == WCR_OK && a && na == 33 && memcmp(a, "secret data for the password test", 33) == 0,
			"engine: CBC + password round trip");
		free(a); a = NULL;

		/* password round trip, wrong password, mixing key and password files */
		f = fopen(ENG_PLAIN, "wb");
		if (f) { fwrite("secret data for the password test", 1, 33, f); fclose(f); }
		remove(ENG_OUT); remove(ENG_OUT2);
		wcr_file_opts_init(&opts);
		opts.iterations = 100000;
		opts.mac_alg = WCR_HASH_SHA512;
		rc = wcr_encrypt_file_password(&opts, "correct horse", ENG_PLAIN, ENG_OUT);
		if (rc == WCR_OK) rc = wcr_decrypt_file_password("correct horse", ENG_OUT, ENG_OUT2);
		a = eng_slurp(ENG_OUT2, &na);
		check(rc == WCR_OK && a && na == 33 && memcmp(a, "secret data for the password test", 33) == 0,
			"engine: password round trip (SHA-512, 100000 iterations)");
		free(a); a = NULL;

		remove(ENG_OUT2);
		check(wcr_decrypt_file_password("wrong horse", ENG_OUT, ENG_OUT2) == WCR_ERR_AUTH && !file_exists(ENG_OUT2),
			"engine: a wrong password gives WCR_ERR_AUTH and no output");
		check(wcr_decrypt_file(key, sizeof(key), ENG_OUT, ENG_OUT2) == WCR_ERR_FORMAT,
			"engine: a password file given to wcr_decrypt_file gives WCR_ERR_FORMAT");
		check(wcr_decrypt_file_password(NULL, ENG_OUT, ENG_OUT2) == WCR_ERR_ARGS &&
			wcr_decrypt_file_password("", ENG_OUT, ENG_OUT2) == WCR_ERR_ARGS,
			"engine: decrypt rejects a NULL or empty password");

		remove(ENG_OUT);
		rc = wcr_encrypt_file(NULL, key, sizeof(key), ENG_PLAIN, ENG_OUT);
		check(rc == WCR_OK && wcr_decrypt_file_password("x", ENG_OUT, ENG_OUT2) == WCR_ERR_FORMAT,
			"engine: a key file given to wcr_decrypt_file_password gives WCR_ERR_FORMAT");
	}

	remove(ENG_PLAIN); remove(ENG_OUT); remove(ENG_OUT2); remove(ENG_BAD);
	wcr_secure_wipe(key, sizeof(key));
}
