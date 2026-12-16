#include <wrapcrypt/legacy/des.h>
#include <wrapcrypt/common.h>
#include <stdio.h>
#include <errno.h>
#include <openssl/rand.h>
#include <string.h>

int wcr_des_set_key(DES_cblock* key, DES_key_schedule* schedule) {
	int rc;

	if (!key || !schedule) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (DES_random_key(key) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	/* -1: wrong parity, -2: weak key */
	if (DES_set_key_checked(key, schedule) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (rc != WCR_OK) {
		if (key) wcr_secure_wipe(key, DES_KEY_SZ);
		if (schedule) wcr_secure_wipe(schedule, DES_SCHEDULE_SZ);
	}

	return rc;
}

int wcr_des_cbc_encrypt_file(const DES_key_schedule* schedule, const char* in_path, const char* out_path) {
	int rc;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[WCR_DES_BLOCK_SIZE];
	unsigned char ciphertext_block[WCR_DES_BLOCK_SIZE];
	// previous ciphertext block that will be XOR with the plaintext before being encrypted
	unsigned char previous_block[WCR_DES_BLOCK_SIZE];
	unsigned char iv[WCR_DES_IV_SIZE];
	unsigned int bytes_read = 0;
	unsigned char bytes_filled = 0;
	unsigned char iobuf[4096];

	if (!schedule || !in_path || !out_path) {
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

	if (RAND_bytes(iv, WCR_DES_IV_SIZE) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), WCR_DES_IV_SIZE, fenc) != WCR_DES_IV_SIZE) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_DES_IV_SIZE);
	while ((bytes_read = fread(plaintext_block,
		sizeof(unsigned char), WCR_DES_BLOCK_SIZE, f)) == WCR_DES_BLOCK_SIZE) {
		for (unsigned int i = 0;i < WCR_DES_BLOCK_SIZE;i++) {
			plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
		}

		DES_ecb_encrypt(&plaintext_block, &ciphertext_block, (DES_key_schedule*)schedule, DES_ENCRYPT);
		// save the previous block for next operation
		memcpy(previous_block, ciphertext_block, WCR_DES_BLOCK_SIZE);
		if (fwrite(ciphertext_block, sizeof(unsigned char), WCR_DES_BLOCK_SIZE, fenc) != WCR_DES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	bytes_filled = WCR_DES_BLOCK_SIZE - bytes_read;
	memset((unsigned char*)(plaintext_block + bytes_read), bytes_filled, bytes_filled);

	for (unsigned int i = 0;i < WCR_DES_BLOCK_SIZE;i++) {
		plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
	}

	DES_ecb_encrypt(&plaintext_block, &ciphertext_block, (DES_key_schedule*)schedule, DES_ENCRYPT);

	if (fwrite(ciphertext_block, sizeof(unsigned char), WCR_DES_BLOCK_SIZE, fenc) != WCR_DES_BLOCK_SIZE) {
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

	wcr_secure_wipe(plaintext_block, WCR_DES_BLOCK_SIZE);

	return rc;
}

int wcr_des_cbc_decrypt_file(const DES_key_schedule* schedule, const char* in_path, const char* out_path) {
	int rc;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[WCR_DES_BLOCK_SIZE];
	unsigned char ciphertext_block[WCR_DES_BLOCK_SIZE];
	unsigned char previous_block[WCR_DES_BLOCK_SIZE];
	unsigned char iv[WCR_DES_IV_SIZE];
	unsigned int bytes_file_read = 0;
	unsigned long file_size = 0;
	long fsize = 0;
	unsigned long no_des_blocks = 0;
	unsigned long block_counter = 0;
	unsigned char pad = 0;
	unsigned char iobuf[4096];

	if (!schedule || !in_path || !out_path) {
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

	if (fseek(fenc, 0, SEEK_END) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	fsize = ftell(fenc);
	if (fsize < 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	file_size = (unsigned long)fsize;

	if (file_size < WCR_DES_IV_SIZE + WCR_DES_BLOCK_SIZE ||
		(file_size - WCR_DES_IV_SIZE) % WCR_DES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	no_des_blocks = (unsigned long)((file_size - WCR_DES_IV_SIZE) / WCR_DES_BLOCK_SIZE);

	if (fseek(fenc, 0, SEEK_SET) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), WCR_DES_IV_SIZE, fenc) != WCR_DES_IV_SIZE) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	memcpy(previous_block, iv, WCR_DES_IV_SIZE);
	while (block_counter < no_des_blocks - 1) {
		if (fread(ciphertext_block, sizeof(unsigned char), WCR_DES_BLOCK_SIZE, fenc) != WCR_DES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		DES_ecb_encrypt(&ciphertext_block, &restored_block, (DES_key_schedule*)schedule, DES_DECRYPT);

		for (unsigned int i = 0;i < WCR_DES_BLOCK_SIZE;i++) {
			restored_block[i] = restored_block[i] ^ previous_block[i];
		}

		memcpy(previous_block, ciphertext_block, WCR_DES_BLOCK_SIZE);

		if (fwrite(restored_block, sizeof(unsigned char), WCR_DES_BLOCK_SIZE, fdec) != WCR_DES_BLOCK_SIZE) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		block_counter += 1;
	}

	if ((bytes_file_read = fread(ciphertext_block, sizeof(unsigned char),
		WCR_DES_BLOCK_SIZE, fenc)) != WCR_DES_BLOCK_SIZE) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	DES_ecb_encrypt(&ciphertext_block, &restored_block, (DES_key_schedule*)schedule, DES_DECRYPT);

	for (unsigned int i = 0;i < WCR_DES_BLOCK_SIZE;i++) {
		restored_block[i] = restored_block[i] ^ previous_block[i];
	}

	pad = restored_block[WCR_DES_BLOCK_SIZE - 1];
	if (pad < 1 || pad > WCR_DES_BLOCK_SIZE) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	for (unsigned int i = WCR_DES_BLOCK_SIZE - pad;i < WCR_DES_BLOCK_SIZE;i++) {
		if (restored_block[i] != pad) {
			rc = WCR_ERR_FORMAT;
			goto cleanup;
		}
	}

	if (fwrite(restored_block, sizeof(unsigned char), WCR_DES_BLOCK_SIZE - pad, fdec) != WCR_DES_BLOCK_SIZE - pad) {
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

	wcr_secure_wipe(restored_block, WCR_DES_BLOCK_SIZE);

	return rc;
}

