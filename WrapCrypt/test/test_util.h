#ifndef WRAPCRYPT_TEST_UTIL_H
#define WRAPCRYPT_TEST_UTIL_H

/* Shared declarations for the wrapcrypt smoke test. Include this first in every test file. */

#include <wrapcrypt/legacy/aes.h>
#include <wrapcrypt/legacy/des.h>
#include <wrapcrypt/rsa.h>
#include <wrapcrypt/ec.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/masterkey.h>
#include <wrapcrypt/hash.h>
#include <wrapcrypt/kdf.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR(p) mkdir((p), 0700)
#endif

/* Scratch files and folders, all matched by wc_test_* in .gitignore. */
#define PLAIN   "wc_test_plain.bin"
#define ENC     "wc_test_enc.bin"
#define DEC     "wc_test_dec.bin"
#define BAD     "wc_test_bad.bin"
#define RSA_DIR "wc_test_rsa"
#define EC_DIR  "wc_test_ec"
#define MK_DIR  "wc_test_mk"

/* ---------- reporting ---------- */
extern int g_fail;
void check(int ok, const char* what);

/* ---------- file helpers ---------- */
extern const size_t SIZES[];   /* plaintext sizes covering block-boundary edge cases */
extern const size_t NSIZES;
int  write_random_file(const char* path, size_t size);
int  files_equal(const char* a, const char* b);
int  truncate_copy(const char* src, const char* dst);
void remove_key_files(const char* dir, const char* pub, const char* priv);
int  flip_last_byte(const char* path);   /* flips one bit in the last byte of a file */
int  file_exists(const char* path);
int  all_zero(const unsigned char* b, size_t n);

/* ---------- hex helpers ---------- */
int    eq_hex(const unsigned char* b, size_t n, const char* hex);
size_t from_hex(const char* hex, unsigned char* out, size_t cap);

/* ---------- test suites (one per file) ---------- */
void test_common(void);       /* test_common.c */
void test_aes(void);          /* test_aes.c */
void test_master_key(void);   /* test_master_key.c */
void test_hash(void);         /* test_hash.c */
void test_kdf(void);          /* test_kdf.c */
void test_engine(void);       /* test_engine.c */
void test_pbkdf2(void);       /* test_kdf.c */
void test_des(void);          /* test_des.c */
void test_rsa(void);          /* test_rsa.c */
void test_ec(void);			  /* test_ec.c */
void test_ecdsa(void);        /* test_ecdsa.c */
void test_dsa(void);          /* test_dsa.c */
void test_ecdh(void);          /* test_ecdh.c */

#endif /* WRAPCRYPT_TEST_UTIL_H */
