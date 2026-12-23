/*
 * wrapcrypt smoke test runner.
 * Each suite lives in its own test_*.c file; shared helpers are in test_util.c.
 * Prints PASS/FAIL per check and returns the number of failures.
 */
#include "test_util.h"

#ifdef _WIN32
 /* Bridges FILE* between this exe's CRT and the OpenSSL DLL. Must be in exactly one .c file. */
#include <openssl/applink.c>
#endif

int main(void) {
	OpenSSL_add_all_algorithms();
	ERR_load_crypto_strings();

	test_common();
	test_aes();
	test_master_key();
	test_hash();
	test_kdf();
	test_pbkdf2();
	test_engine();
	test_des();
	test_rsa();
	test_ec();
	test_ecdsa();
	test_dsa();
	test_ecdh();
	test_vectors();

	remove(PLAIN); remove(ENC); remove(DEC); remove(BAD);

	printf("\n%s: %d failure(s)\n", g_fail ? "FAILED" : "ALL PASSED", g_fail);

	EVP_cleanup();
	ERR_free_strings();
	return g_fail;
}
