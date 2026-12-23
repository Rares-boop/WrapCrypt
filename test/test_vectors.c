/* wrapcrypt known-answer test: engine AES modes vs NIST SP 800-38A, appendix F. */
#include "test_util.h"
#include <internal/engine_int.h>

/* The same in every vector of the standard */
#define NIST_PT \
	"6bc1bee22e409f96e93d7e117393172a" \
	"ae2d8a571e03ac9c9eb76fac45af8e51" \
	"30c81c46a35ce411e5fbc1191a0a52ef" \
	"f69f2445df4f9b17ad2b417be66c3710"
#define NIST_IV     "000102030405060708090a0b0c0d0e0f"   /* CBC, CFB, OFB */
#define NIST_CTR    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"   /* CTR */
#define NIST_KEY128 "2b7e151628aed2a6abf7158809cf4f3c"
#define NIST_KEY192 "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"
#define NIST_KEY256 "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"

/* Encrypts the NIST plaintext and decrypts the NIST ciphertext with one mode. */
static void run_vector(const char* what, wcr_aes_mode mode,
	const char* key_hex, const char* iv_hex, const char* ct_hex) {
	unsigned char key[32], iv[16], pt[64], ct[64], out[64];
	size_t key_len = from_hex(key_hex, key, sizeof(key));
	const wcr_mode_ops* ops = wcr_mode_get(mode);
	wcr_mode_ctx ctx;
	int ok = 1;

	if (!ops || from_hex(iv_hex, iv, sizeof(iv)) != sizeof(iv) ||
		from_hex(NIST_PT, pt, sizeof(pt)) != sizeof(pt) ||
		from_hex(ct_hex, ct, sizeof(ct)) != sizeof(ct)) {
		check(0, what);
		return;
	}

	/* encrypt: plaintext in, must give the NIST ciphertext */
	if (ops->init(&ctx, key, key_len, iv, 1) != WCR_OK) ok = 0;
	if (ops->encrypt(&ctx, pt, out, sizeof(out)) != WCR_OK) ok = 0;
	if (memcmp(out, ct, sizeof(out)) != 0) ok = 0;

	/* decrypt: NIST ciphertext in, must give the plaintext back */
	if (ops->init(&ctx, key, key_len, iv, 0) != WCR_OK) ok = 0;
	if (ops->decrypt(&ctx, ct, out, sizeof(out)) != WCR_OK) ok = 0;
	if (memcmp(out, pt, sizeof(out)) != 0) ok = 0;

	check(ok, what);
}

void test_vectors(void) {
	printf("\n== NIST SP 800-38A ==\n");

	run_vector("F.5.1/F.5.2 CTR-AES128", WCR_MODE_CTR, NIST_KEY128, NIST_CTR,
		"874d6191b620e3261bef6864990db6ce"
		"9806f66b7970fdff8617187bb9fffdff"
		"5ae4df3edbd5d35e5b4f09020db03eab"
		"1e031dda2fbe03d1792170a0f3009cee");

	run_vector("F.5.3/F.5.4 CTR-AES192", WCR_MODE_CTR, NIST_KEY192, NIST_CTR,
		"1abc932417521ca24f2b0459fe7e6e0b"
		"090339ec0aa6faefd5ccc2c6f4ce8e94"
		"1e36b26bd1ebc670d1bd1d665620abf7"
		"4f78a7f6d29809585a97daec58c6b050");

	run_vector("F.5.5/F.5.6 CTR-AES256", WCR_MODE_CTR, NIST_KEY256, NIST_CTR,
		"601ec313775789a5b7a7f504bbf3d228"
		"f443e3ca4d62b59aca84e990cacaf5c5"
		"2b0930daa23de94ce87017ba2d84988d"
		"dfc9c58db67aada613c2dd08457941a6");

	run_vector("F.2.1/F.2.2 CBC-AES128", WCR_MODE_CBC, NIST_KEY128, NIST_IV,
		"7649abac8119b246cee98e9b12e9197d"
		"5086cb9b507219ee95db113a917678b2"
		"73bed6b8e3c1743b7116e69e22229516"
		"3ff1caa1681fac09120eca307586e1a7");

	run_vector("F.2.3/F.2.4 CBC-AES192", WCR_MODE_CBC, NIST_KEY192, NIST_IV,
		"4f021db243bc633d7178183a9fa071e8"
		"b4d9ada9ad7dedf4e5e738763f69145a"
		"571b242012fb7ae07fa9baac3df102e0"
		"08b0e27988598881d920a9e64f5615cd");

	run_vector("F.2.5/F.2.6 CBC-AES256", WCR_MODE_CBC, NIST_KEY256, NIST_IV,
		"f58c4c04d6e5f1ba779eabfb5f7bfbd6"
		"9cfc4e967edb808d679f777bc6702c7d"
		"39f23369a9d9bacfa530e26304231461"
		"b2eb05e2c39be9fcda6c19078c6a9d1b");

	run_vector("F.3.13/F.3.14 CFB128-AES128", WCR_MODE_CFB, NIST_KEY128, NIST_IV,
		"3b3fd92eb72dad20333449f8e83cfb4a"
		"c8a64537a0b3a93fcde3cdad9f1ce58b"
		"26751f67a3cbb140b1808cf187a4f4df"
		"c04b05357c5d1c0eeac4c66f9ff7f2e6");

	run_vector("F.3.15/F.3.16 CFB128-AES192", WCR_MODE_CFB, NIST_KEY192, NIST_IV,
		"cdc80d6fddf18cab34c25909c99a4174"
		"67ce7f7f81173621961a2b70171d3d7a"
		"2e1e8a1dd59b88b1c8e60fed1efac4c9"
		"c05f9f9ca9834fa042ae8fba584b09ff");

	run_vector("F.3.17/F.3.18 CFB128-AES256", WCR_MODE_CFB, NIST_KEY256, NIST_IV,
		"dc7e84bfda79164b7ecd8486985d3860"
		"39ffed143b28b1c832113c6331e5407b"
		"df10132415e54b92a13ed0a8267ae2f9"
		"75a385741ab9cef82031623d55b1e471");

	run_vector("F.4.1/F.4.2 OFB-AES128", WCR_MODE_OFB, NIST_KEY128, NIST_IV,
		"3b3fd92eb72dad20333449f8e83cfb4a"
		"7789508d16918f03f53c52dac54ed825"
		"9740051e9c5fecf64344f7a82260edcc"
		"304c6528f659c77866a510d9c1d6ae5e");

	run_vector("F.4.3/F.4.4 OFB-AES192", WCR_MODE_OFB, NIST_KEY192, NIST_IV,
		"cdc80d6fddf18cab34c25909c99a4174"
		"fcc28b8d4c63837c09e81700c1100401"
		"8d9a9aeac0f6596f559c6d4daf59a5f2"
		"6d9f200857ca6c3e9cac524bd9acc92a");

	run_vector("F.4.5/F.4.6 OFB-AES256", WCR_MODE_OFB, NIST_KEY256, NIST_IV,
		"dc7e84bfda79164b7ecd8486985d3860"
		"4febdc6740d20b3ac88f6ad82a4fb08d"
		"71ab47a086e86eedf39d1c5bba97c408"
		"0126141d67f37be8538f5a8be740e484");
}
