/* wrapcrypt smoke test: ECDSA keystore. */
#include "test_util.h"

void test_ecdsa(void) {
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
