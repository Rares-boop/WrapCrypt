/* wrapcrypt smoke test: RSA keystore. */
#include "test_util.h"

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

void test_rsa(void) {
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
