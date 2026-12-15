#ifndef ECDSA_H
#define ECDSA_H

#define ECDSA_PUB "ECDSAPubKey.pem"
#define ECDSA_PRIV "ECDSAPrivKey.pem"

#include <openssl/ec.h>
#include <wrapcrypt/common.h>

#ifdef  __cplusplus
extern "C" {
#endif

	int load_ec_keypair(EC_KEY** ec_keypair, int nid, const char* path,
		const char* password, wcr_key_status* out_status);
	int generate_ec_keypair(EC_KEY** ec_keypair, int nid);

#ifdef __cplusplus
}
#endif // ! _cplusplus


#endif // !ECDSA_H

