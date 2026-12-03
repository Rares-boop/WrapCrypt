/* wrapcrypt smoke test: AES master key save/load (PBKDF2 + key wrap). */
#include "test_util.h"

void test_master_key(void) {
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
