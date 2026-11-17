#ifndef RSA_H
#define RSA_H

#define RSA_PUB "RSAPubKey.pem"
#define RSA_PRIV "RSAPrivKey.pem"
#define RSA_MIN_SIZE 3072

#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <stddef.h>
#include <direct.h>
#include <errno.h>
#include <malloc.h>
#include <string.h>
#include <Windows.h>
#include <openssl/err.h>
#include <io.h>
#include <openssl/bn.h>

#ifdef __cplusplus
extern "C" {
#endif

	int load_rsa_keys(RSA** rsa_keypair, int bits, const char* path, char** password);
	void rsa_free_key(RSA** key);
	void clear_rsa_password(char** password);

#ifdef __cplusplus
}
#endif

#endif // !rsa.h

