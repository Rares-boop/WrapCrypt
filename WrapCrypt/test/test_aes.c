/* wrapcrypt smoke test: AES file modes (CBC, PCBC, CFB, OFB, CTR). */
#include "test_util.h"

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

void test_aes(void) {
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
