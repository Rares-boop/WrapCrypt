/* wrapcrypt smoke test: DES (legacy). */
#include "test_util.h"

void test_des(void) {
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
