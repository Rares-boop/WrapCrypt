#include <wrapcrypt/legacy/aes.h>
#include <internal/fsutil.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#define IOBUF_SIZE 4096

int wcr_aes_set_key(const unsigned char* key, size_t key_len, AES_KEY* enc, AES_KEY* dec) {
	int rc;

	if (!key || (!enc && !dec)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (key_len != WCR_AES_128_BYTES && key_len != WCR_AES_192_BYTES &&
		key_len != WCR_AES_256_BYTES) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (enc) {
		if (AES_set_encrypt_key(key, (int)(key_len * 8), enc) != 0) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}

	if (dec) {
		if (AES_set_decrypt_key(key, (int)(key_len * 8), dec) != 0) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}

	rc = WCR_OK;

cleanup:
	if (rc != WCR_OK) {
		if (enc) wcr_secure_wipe(enc, sizeof(AES_KEY));
		if (dec) wcr_secure_wipe(dec, sizeof(AES_KEY));
	}

	return rc;
}

static void ctr_increment(unsigned char ctr[AES_BLOCK_SIZE]) {
	for (int i = AES_BLOCK_SIZE - 1;i >= 0;i--) {
		if (++ctr[i] != 0) {
			break;
		}
	}
}

int wcr_aes_cbc_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	// previous ciphertext block that will be XOR with the plaintext before being encrypted
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	size_t bytes_read = 0;
	unsigned char bytes_filled = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	f = fopen(in_path, "rb");
	if (!f) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	fenc = fopen(out_path, "wb");
	if (!fenc) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (RAND_bytes(iv, WCR_AES_IV_LEN) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while ((bytes_read = fread(plaintext_block,
		sizeof(unsigned char), AES_BLOCK_SIZE, f)) == AES_BLOCK_SIZE) {
		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
		}

		AES_encrypt(plaintext_block, ciphertext_block, enc);
		// save the previous block for next operation
		memcpy(previous_block, ciphertext_block, AES_BLOCK_SIZE);
		if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}
	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	bytes_filled = (unsigned char)(AES_BLOCK_SIZE - bytes_read);
	memset((unsigned char*)(plaintext_block + bytes_read), bytes_filled, bytes_filled);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
	}

	AES_encrypt(plaintext_block, ciphertext_block, enc);
	if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}

	if (fenc) {
		if (fclose(fenc) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fenc = NULL;


		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(plaintext_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_cbc_decrypt_file(const AES_KEY* dec, const char* in_path, const char* out_path) {
	int rc;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	size_t bytes_file_read = 0;
	uint64_t file_size = 0;
	uint64_t no_aes_blocks = 0;
	uint64_t block_counter = 0;
	unsigned char pad = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!dec || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	fenc = fopen(in_path, "rb");
	if (!fenc) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	fdec = fopen(out_path, "wb");
	if (!fdec) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = wcr_file_size(fenc, &file_size);
	if (rc < 0) goto cleanup;

	if (file_size < WCR_AES_IV_LEN + AES_BLOCK_SIZE ||
		(file_size - WCR_AES_IV_LEN) % AES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	no_aes_blocks = (file_size - WCR_AES_IV_LEN) / AES_BLOCK_SIZE;

	if (fread(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while (block_counter < no_aes_blocks - 1) {
		if (fread(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc)
			!= AES_BLOCK_SIZE) {
			rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
			goto cleanup;
		}

		AES_decrypt(ciphertext_block, restored_block, dec);

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			restored_block[i] = restored_block[i] ^ previous_block[i];
		}

		memcpy(previous_block, ciphertext_block, AES_BLOCK_SIZE);

		if (fwrite(restored_block, sizeof(unsigned char), AES_BLOCK_SIZE, fdec)
			!= AES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		block_counter += 1;
	}

	if ((bytes_file_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) != AES_BLOCK_SIZE) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}
	AES_decrypt(ciphertext_block, restored_block, dec);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		restored_block[i] = restored_block[i] ^ previous_block[i];
	}

	pad = restored_block[AES_BLOCK_SIZE - 1];
	if (pad < 1 || pad > AES_BLOCK_SIZE) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	for (unsigned int i = AES_BLOCK_SIZE - pad;i < AES_BLOCK_SIZE;i++) {
		if (restored_block[i] != pad) {
			rc = WCR_ERR_FORMAT;
			goto cleanup;
		}
	}

	if (fwrite(restored_block, sizeof(unsigned char), (size_t)(AES_BLOCK_SIZE - pad), fdec)
		!= (size_t)(AES_BLOCK_SIZE - pad)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fdec = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(restored_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_pcbc_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;

	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char temp_block[AES_BLOCK_SIZE];
	unsigned char bytes_read = 0;
	unsigned char bytes_filled = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	f = fopen(in_path, "rb");
	if (!f) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	fenc = fopen(out_path, "wb");
	if (!fenc) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (RAND_bytes(iv, WCR_AES_IV_LEN) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while ((bytes_read = (unsigned char)fread(plaintext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, f)) == AES_BLOCK_SIZE) {

		//save temp_block so we can xor the new previous_block with the ciphertext
		memcpy(temp_block, plaintext_block, AES_BLOCK_SIZE);

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
		}

		AES_encrypt(plaintext_block, ciphertext_block, enc);

		if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc)
			!= AES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			previous_block[i] = temp_block[i] ^ ciphertext_block[i];
		}
	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	bytes_filled = (unsigned char)(AES_BLOCK_SIZE - bytes_read);
	memset(plaintext_block + bytes_read, bytes_filled, bytes_filled);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
	}

	AES_encrypt(plaintext_block, ciphertext_block, enc);
	if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc)
		!= AES_BLOCK_SIZE) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}
	wcr_secure_wipe(iobuf, sizeof(iobuf));

	if (fenc) {
		if (fclose(fenc) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fenc = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(plaintext_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(temp_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(previous_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_pcbc_decrypt_file(const AES_KEY* dec, const char* in_path, const char* out_path) {
	int rc;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	size_t bytes_file_read = 0;
	uint64_t file_size = 0;
	uint64_t no_aes_blocks = 0;
	uint64_t block_counter = 0;
	unsigned char pad = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!dec || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	fenc = fopen(in_path, "rb");
	if (!fenc) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	fdec = fopen(out_path, "wb");
	if (!fdec) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = wcr_file_size(fenc, &file_size);
	if (rc < 0) goto cleanup;

	if (file_size < WCR_AES_IV_LEN + AES_BLOCK_SIZE ||
		(file_size - WCR_AES_IV_LEN) % AES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	no_aes_blocks = (file_size - WCR_AES_IV_LEN) / AES_BLOCK_SIZE;

	if (fread(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while (block_counter < no_aes_blocks - 1) {
		if (fread(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc)
			!= AES_BLOCK_SIZE) {
			rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
			goto cleanup;
		}

		AES_decrypt(ciphertext_block, restored_block, dec);

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			restored_block[i] = restored_block[i] ^ previous_block[i];
			previous_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		if (fwrite(restored_block, sizeof(unsigned char), AES_BLOCK_SIZE, fdec)
			!= AES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		block_counter += 1;

	}

	if ((bytes_file_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) != AES_BLOCK_SIZE) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	AES_decrypt(ciphertext_block, restored_block, dec);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		restored_block[i] = restored_block[i] ^ previous_block[i];
	}

	pad = restored_block[AES_BLOCK_SIZE - 1];
	if (pad < 1 || pad > AES_BLOCK_SIZE) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	for (unsigned int i = AES_BLOCK_SIZE - pad;i < AES_BLOCK_SIZE;i++) {
		if (restored_block[i] != pad) {
			rc = WCR_ERR_FORMAT;
			goto cleanup;
		}
	}

	if (fwrite(restored_block, sizeof(unsigned char),
		(size_t)(AES_BLOCK_SIZE - pad), fdec) != (size_t)(AES_BLOCK_SIZE - pad)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fdec = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(restored_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(previous_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_cfb_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	size_t bytes_read = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	f = fopen(in_path, "rb");
	if (!f) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	fenc = fopen(out_path, "wb");
	if (!fenc) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (RAND_bytes(iv, WCR_AES_IV_LEN) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while ((bytes_read = fread(plaintext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, f)) > 0) {

		AES_encrypt(previous_block, ciphertext_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			ciphertext_block[i] = ciphertext_block[i] ^ plaintext_block[i];
		}

		memcpy(previous_block, ciphertext_block, bytes_read);
		if (fwrite(ciphertext_block, sizeof(unsigned char), bytes_read, fenc) != bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}

	if (fenc) {
		if (fclose(fenc) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fenc = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(plaintext_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_cfb_decrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	size_t bytes_read = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	fenc = fopen(in_path, "rb");
	if (!fenc) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	fdec = fopen(out_path, "wb");
	if (!fdec) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while ((bytes_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) > 0) {

		AES_encrypt(previous_block, restored_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			restored_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		memcpy(previous_block, ciphertext_block, AES_BLOCK_SIZE);

		if (fwrite(restored_block, sizeof(unsigned char), bytes_read, fdec) != bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}
	}

	if (ferror(fenc)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fdec = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(restored_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_ofb_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	unsigned char previous_block[AES_BLOCK_SIZE];
	size_t bytes_read;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	f = fopen(in_path, "rb");
	if (!f) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	fenc = fopen(out_path, "wb");
	if (!fenc) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (RAND_bytes(iv, WCR_AES_IV_LEN) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while ((bytes_read = fread(plaintext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, f)) > 0) {

		AES_encrypt(previous_block, ciphertext_block, enc);

		memcpy(previous_block, ciphertext_block, bytes_read);

		for (size_t i = 0;i < bytes_read;i++) {
			ciphertext_block[i] = ciphertext_block[i] ^ plaintext_block[i];
		}

		if (fwrite(ciphertext_block, sizeof(unsigned char), bytes_read, fenc)
			!= bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}

	if (fenc) {
		if (fclose(fenc) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fenc = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(plaintext_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(previous_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_ofb_decrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char iv[WCR_AES_IV_LEN];
	unsigned char previous_block[AES_BLOCK_SIZE];
	size_t bytes_read;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	fenc = fopen(in_path, "rb");
	if (!fenc) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	fdec = fopen(out_path, "wb");
	if (!fdec) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), WCR_AES_IV_LEN, fenc) != WCR_AES_IV_LEN) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_AES_IV_LEN);
	while ((bytes_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) > 0) {

		AES_encrypt(previous_block, restored_block, enc);

		memcpy(previous_block, restored_block, bytes_read);

		for (size_t i = 0;i < bytes_read;i++) {
			restored_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		if (fwrite(restored_block, sizeof(unsigned char), bytes_read, fdec) != bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

	}

	if (ferror(fenc)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fdec = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(restored_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(previous_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_ctr_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char nonce_ctr[AES_BLOCK_SIZE];
	size_t bytes_read = 0;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	f = fopen(in_path, "rb");
	if (!f) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	fenc = fopen(out_path, "wb");
	if (!fenc) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (RAND_bytes(nonce_ctr, AES_BLOCK_SIZE) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(nonce_ctr, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	while ((bytes_read = fread(plaintext_block, sizeof(unsigned char), AES_BLOCK_SIZE, f)) > 0) {
		AES_encrypt(nonce_ctr, ciphertext_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			ciphertext_block[i] = ciphertext_block[i] ^ plaintext_block[i];
		}

		if (fwrite(ciphertext_block, sizeof(unsigned char), bytes_read, fenc) != bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		ctr_increment(nonce_ctr);
	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}

	if (fenc) {
		if (fclose(fenc) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fenc = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(plaintext_block, AES_BLOCK_SIZE);
	wcr_secure_wipe(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_aes_ctr_decrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path) {
	int rc;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char nonce_ctr[AES_BLOCK_SIZE];
	size_t bytes_read;
	unsigned char iobuf[IOBUF_SIZE];

	if (!enc || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	fenc = fopen(in_path, "rb");
	if (!fenc) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	fdec = fopen(out_path, "wb");
	if (!fdec) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fread(nonce_ctr, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		rc = ferror(fenc) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	while ((bytes_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) > 0) {
		AES_encrypt(nonce_ctr, restored_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			restored_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		if (fwrite(restored_block, sizeof(unsigned char), bytes_read, fdec) != bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		ctr_increment(nonce_ctr);

	}

	if (ferror(fenc)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fdec = NULL;

		if (rc != WCR_OK) remove(out_path);
	}

	wcr_secure_wipe(iobuf, sizeof(iobuf));
	wcr_secure_wipe(restored_block, AES_BLOCK_SIZE);

	return rc;
}
