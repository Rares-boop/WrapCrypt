#ifndef ECDSA_H
#define ECDSA_H

#define ECDSA_PUB "ECDSAPubKey.pem"
#define ECDSA_PRIV "ECDSAPrivKey.pem"

#include <openssl/ec.h>

#ifdef  __cplusplus
extern "C" {
#endif

	typedef enum { KEY_OK, KEY_MISSING, KEY_ERROR, KEY_CREATED } key_status;

	int load_ec_keypair(EC_KEY** ec_keypair, int nid, const char* path,
		const char* password, key_status* out_status);
	int generate_ec_keypair(EC_KEY** ec_keypair, int nid);

#ifdef __cplusplus
}
#endif // ! _cplusplus


#endif // !ECDSA_H

