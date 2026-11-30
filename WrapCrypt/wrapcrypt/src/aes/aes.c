#include <wrapcrypt/aes.h>
#include <internal/fsutil.h>
#include <openssl/evp.h>

#define MK_SALT_LEN      16
#define MK_ITERATIONS    600000
#define MK_MAGIC         "WCRK"
#define MK_VERSION       1
#define MK_WRAP_OVERHEAD 8       /* AES key wrap adds 8 bytes */

int set_aes_key(const unsigned char* key, size_t key_len, AES_KEY* enc, AES_KEY* dec) {
	int rc = -1;

	if (!key || (!enc && !dec)) {
		fprintf(stderr, "Invalid arguments for setting AES key\n");
		goto cleanup;
	}

	if (key_len != AES_128_BYTES && key_len != AES_192_BYTES &&
		key_len != AES_256_BYTES) {
		fprintf(stderr, "Invalid key length\n");
		goto cleanup;
	}

	if (enc) {
		if (AES_set_encrypt_key(key, (int) (key_len * 8), enc) != 0) {
			fprintf(stderr, "AES Encrypt key could not be set\n");
			goto cleanup;
		}
	}

	if (dec) {
		if (AES_set_decrypt_key(key, (int) (key_len * 8), dec) != 0) {
			fprintf(stderr, "AES Decrypt key could not be set\n");
			goto cleanup;
		}
	}

	rc = 0;

cleanup:
	if (rc != 0) {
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

int aes_cbc_encrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	// previous ciphertext block that will be XOR with the plaintext before being encrypted
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	unsigned int bytes_read = 0;
	unsigned char bytes_filled = 0;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "AES Encryption arguments missing or not set\n");
		goto cleanup;
	}

	f = fopen(input, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	fenc = fopen(output, "wb");
	if (!fenc) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}

	if (RAND_bytes(iv, AES_IV_LEN) != 1) {
		fprintf(stderr, "AES IV could not initialize\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while ((bytes_read = fread(plaintext_block,
		sizeof(unsigned char), AES_BLOCK_SIZE, f)) == AES_BLOCK_SIZE) {
		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			plaintext_block[i] = plaintext_block[i] ^ previous_block[i];

		}

		AES_encrypt(plaintext_block, ciphertext_block, enc);
		// save the previous block for next operation
		memcpy_s(previous_block, AES_BLOCK_SIZE, ciphertext_block, AES_BLOCK_SIZE);
		if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}
	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	bytes_filled = AES_BLOCK_SIZE - bytes_read;
	memset((unsigned char*)(plaintext_block + bytes_read), bytes_filled, bytes_filled);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
	}

	AES_encrypt(plaintext_block, ciphertext_block, enc);
	if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	if (fenc) {
		if (fclose(fenc) != 0) {
			fprintf(stderr, "Could not finalize output file\n");
			rc = -1;
		}
		fenc = NULL;
		if (rc != 0) remove(output);
	}

	SecureZeroMemory(plaintext_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_cbc_decrypt_file(const AES_KEY* dec, const char* input, const char* output) {
	int rc = -1;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	unsigned int bytes_file_read = 0;
	unsigned long file_size = 0;
	unsigned long no_aes_blocks = 0;
	unsigned long block_counter = 0;
	unsigned char pad = 0;
	unsigned char iobuf[4096];

	if (!dec || !input || !output) {
		fprintf(stderr, "AES Dectyption arguments missing or not set\n");
		goto cleanup;
	}

	fenc = fopen(input, "rb");
	if (!fenc) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}

	fdec = fopen(output, "wb");
	if (!fdec) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	fseek(fenc, 0, SEEK_END);
	file_size = ftell(fenc);

	if ((long)file_size < 0 ||
		file_size < AES_IV_LEN + AES_BLOCK_SIZE ||
		(file_size - AES_IV_LEN) % AES_BLOCK_SIZE != 0) {
		fprintf(stderr, "Invalid encrypted file size\n");
		goto cleanup;
	}

	no_aes_blocks = (unsigned long)((file_size - AES_IV_LEN) / AES_BLOCK_SIZE);
	fseek(fenc, 0, SEEK_SET);

	if (fread(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "AES iv could not be read\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while (block_counter < no_aes_blocks - 1) {
		if (fread(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
			fprintf(stderr, "Read error on input file\n");
			goto cleanup;
		}

		AES_decrypt(ciphertext_block, restored_block, dec);

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			restored_block[i] = restored_block[i] ^ previous_block[i];
		}

		memcpy_s(previous_block, AES_BLOCK_SIZE, ciphertext_block, AES_BLOCK_SIZE);

		if (fwrite(restored_block, sizeof(unsigned char), AES_BLOCK_SIZE, fdec) != AES_BLOCK_SIZE) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

		block_counter += 1;
	}

	if ((bytes_file_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) != AES_BLOCK_SIZE) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}
	AES_decrypt(ciphertext_block, restored_block, dec);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		restored_block[i] = restored_block[i] ^ previous_block[i];
	}

	pad = restored_block[AES_BLOCK_SIZE - 1];
	if (pad < 1 || pad > AES_BLOCK_SIZE) {
		fprintf(stderr, "Invalid padding\n");
		goto cleanup;
	}

	for (unsigned int i = AES_BLOCK_SIZE - pad;i < AES_BLOCK_SIZE;i++) {
		if (restored_block[i] != pad) {
			fprintf(stderr, "Invalid padding\n");
			goto cleanup;
		}
	}

	if (fwrite(restored_block, sizeof(unsigned char), AES_BLOCK_SIZE - pad, fdec) != AES_BLOCK_SIZE - pad) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0) {
			fprintf(stderr, "Could not finalize output file\n");
			rc = -1;
		}
		fdec = NULL;
		if (rc != 0) remove(output);
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	SecureZeroMemory(restored_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_pcbc_encrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;

	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char temp_block[AES_BLOCK_SIZE];
	unsigned char bytes_read = 0;
	unsigned char bytes_filled = 0;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "AES encryption arguments missing or not set\n");
		goto cleanup;
	}

	f = fopen(input, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	fenc = fopen(output, "wb");
	if (!fenc) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}

	if (RAND_bytes(iv, AES_IV_LEN) != 1) {
		fprintf(stderr, "AES IV could not initialize\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "Write error on file output\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while ((bytes_read = (unsigned char)fread(plaintext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, f)) == AES_BLOCK_SIZE) {

		//save temp_block so we can xor the new previous_block with the ciphertext
		memcpy_s(temp_block, AES_BLOCK_SIZE, plaintext_block, AES_BLOCK_SIZE);

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
		}

		AES_encrypt(plaintext_block, ciphertext_block, enc);

		if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
			fprintf(stderr, "Write error on file output\n");
			goto cleanup;
		}

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			previous_block[i] = temp_block[i] ^ ciphertext_block[i];
		}
	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	bytes_filled = AES_BLOCK_SIZE - bytes_read;
	memset(plaintext_block + bytes_read, bytes_filled, bytes_filled);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
	}

	AES_encrypt(plaintext_block, ciphertext_block, enc);
	if (fwrite(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		fprintf(stderr, "Write error on file output\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (f) {
		fclose(f);
		f = NULL;
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	if (fenc) {
		if (fclose(fenc) != 0) {
			fprintf(stderr, "Could not finalize output file\n");
			rc = -1;
		}
		fenc = NULL;
		if (rc != 0) remove(output);
	}

	SecureZeroMemory(plaintext_block, AES_BLOCK_SIZE);
	SecureZeroMemory(temp_block, AES_BLOCK_SIZE);
	SecureZeroMemory(previous_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_pcbc_decrypt_file(const AES_KEY* dec, const char* input, const char* output) {
	int rc = -1;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	unsigned int bytes_file_read = 0;
	unsigned long file_size = 0;
	long fsize = 0;
	unsigned long no_aes_blocks = 0;
	unsigned long block_counter = 0;
	unsigned char pad = 0;
	unsigned char iobuf[4096];

	if (!dec || !input || !output) {
		fprintf(stderr, "AES Decryption arguments missing\n");
		goto cleanup;
	}

	fenc = fopen(input, "rb");
	if (!fenc) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}

	fdec = fopen(output, "wb");
	if (!fdec) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	if (fseek(fenc, 0, SEEK_END) != 0) {
		fprintf(stderr, "Seek error on input file\n");
		goto cleanup;
	}

	fsize = ftell(fenc);
	if (fsize < 0) {
		fprintf(stderr, "Could not get input file size\n");
		goto cleanup;
	}

	file_size = (unsigned long)fsize;

	if ((long)file_size < 0 ||
		file_size < AES_IV_LEN + AES_BLOCK_SIZE ||
		(file_size - AES_IV_LEN) % AES_BLOCK_SIZE != 0) {
		fprintf(stderr, "Invalid encrypted file size\n");
		goto cleanup;
	}

	no_aes_blocks = (unsigned long)((file_size - AES_IV_LEN) / AES_BLOCK_SIZE);

	if (fseek(fenc, 0, SEEK_SET) != 0) {
		fprintf(stderr, "Seek error on input file\n");
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "AES iv could not be read\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while (block_counter < no_aes_blocks - 1) {
		if (fread(ciphertext_block, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
			fprintf(stderr, "Read error on input file\n");
			goto cleanup;
		}

		AES_decrypt(ciphertext_block, restored_block, dec);

		for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
			restored_block[i] = restored_block[i] ^ previous_block[i];
			previous_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		if (fwrite(restored_block, sizeof(unsigned char), AES_BLOCK_SIZE, fdec) != AES_BLOCK_SIZE) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

		block_counter += 1;

	}

	if ((bytes_file_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) != AES_BLOCK_SIZE) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	AES_decrypt(ciphertext_block, restored_block, dec);

	for (unsigned int i = 0;i < AES_BLOCK_SIZE;i++) {
		restored_block[i] = restored_block[i] ^ previous_block[i];
	}

	pad = restored_block[AES_BLOCK_SIZE - 1];
	if (pad < 1 || pad > AES_BLOCK_SIZE) {
		fprintf(stderr, "Invalid padding\n");
		goto cleanup;
	}

	for (unsigned int i = AES_BLOCK_SIZE - pad;i < AES_BLOCK_SIZE;i++) {
		if (restored_block[i] != pad) {
			fprintf(stderr, "Invalid padding\n");
			goto cleanup;
		}
	}

	if (fwrite(restored_block, sizeof(unsigned char),
		AES_BLOCK_SIZE - pad, fdec) != AES_BLOCK_SIZE - pad) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0) {
			fprintf(stderr, "Could not finalize output file\n");
			rc = -1;
		}
		fdec = NULL;
		if (rc != 0) remove(output);
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	SecureZeroMemory(restored_block, AES_BLOCK_SIZE);
	SecureZeroMemory(previous_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_cfb_encrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	size_t bytes_read = 0;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "Invalid arguments for AES encryption\n");
		goto cleanup;
	}

	f = fopen(input, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}

	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	fenc = fopen(output, "wb");
	if (!fenc) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}

	if (RAND_bytes(iv, AES_IV_LEN) != 1) {
		fprintf(stderr, "AES IV could not be initialized\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while ((bytes_read = fread(plaintext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, f)) > 0) {

		AES_encrypt(previous_block, ciphertext_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			ciphertext_block[i] = ciphertext_block[i] ^ plaintext_block[i];
		}

		memcpy_s(previous_block, AES_BLOCK_SIZE, ciphertext_block, bytes_read);
		if (fwrite(ciphertext_block, sizeof(unsigned char), bytes_read, fenc) != bytes_read) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (f) {
		if (fclose(f) != 0) {
			perror("fclose f");
		}
		f = NULL;
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	if (fenc) {
		if (fclose(fenc) != 0) {
			fprintf(stderr, "Could not finalize output file\n");
			rc = -1;
		}
		fenc = NULL;
		if (rc != 0) remove(output);
	}

	SecureZeroMemory(plaintext_block, AES_BLOCK_SIZE);
	SecureZeroMemory(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_cfb_decrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char previous_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	size_t bytes_read = 0;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "Invalid arguments for AES file decryption\n");
		goto cleanup;
	}

	fenc = fopen(input, "rb");
	if (!fenc) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}

	fdec = fopen(output, "wb");
	if (!fdec) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "AES iv could not be read\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while ((bytes_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) > 0) {

		AES_encrypt(previous_block, restored_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			restored_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		memcpy_s(previous_block, AES_BLOCK_SIZE, ciphertext_block, AES_BLOCK_SIZE);

		if (fwrite(restored_block, sizeof(unsigned char), bytes_read, fdec) != bytes_read) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}
	}

	if (ferror(fenc)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (fenc) {
		if (fclose(fenc) != 0) {
			perror("fclose fenc");
		}
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0) {
			perror("fclose fdec");
			rc = -1;
		}
		fdec = NULL;
		if (rc != 0) remove(output);
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));
	
	SecureZeroMemory(restored_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_ofb_encrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	unsigned char previous_block[AES_BLOCK_SIZE];
	size_t bytes_read;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "Invalid arguments for AES encrption\n");
		goto cleanup;
	}

	f = fopen(input, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(f, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer could not be set\n");
		goto cleanup;
	}

	fenc = fopen(output, "wb");
	if (!fenc) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}
	
	if (RAND_bytes(iv, AES_IV_LEN) != 1) {
		fprintf(stderr, "AES IV could not be initialized\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while ((bytes_read = fread(plaintext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, f)) > 0) {

		AES_encrypt(previous_block, ciphertext_block, enc);

		memcpy_s(previous_block, AES_BLOCK_SIZE, ciphertext_block, bytes_read);

		for (size_t i = 0;i < bytes_read;i++) {
			ciphertext_block[i] = ciphertext_block[i] ^ plaintext_block[i];
		}

		if (fwrite(ciphertext_block, sizeof(unsigned char), bytes_read, fenc) != bytes_read) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (f) {
		if (fclose(f) != 0) {
			perror("fclose f");
		}
		f = NULL;
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	if (fenc) {
		if (fclose(fenc) != 0) {
			perror("fclose fenc");
			rc = -1;
		}
		fenc = NULL;
		if (rc != 0) remove(output);
	}

	SecureZeroMemory(plaintext_block, AES_BLOCK_SIZE);
	SecureZeroMemory(previous_block, AES_BLOCK_SIZE);
	SecureZeroMemory(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_ofb_decrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char iv[AES_IV_LEN];
	unsigned char previous_block[AES_BLOCK_SIZE];
	size_t bytes_read;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "Invalid arguments for AES decryption\n");
		goto cleanup;
	}

	fenc = fopen(input, "rb");
	if (!fenc) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}

	fdec = fopen(output, "wb");
	if (!fdec) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(fdec, (char*)iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), AES_IV_LEN, fenc) != AES_IV_LEN) {
		fprintf(stderr, "AES IV could not be read\n");
		goto cleanup;
	}

	memcpy_s(previous_block, AES_BLOCK_SIZE, iv, AES_IV_LEN);
	while ((bytes_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) > 0) {

		AES_encrypt(previous_block, restored_block, enc);

		memcpy_s(previous_block, AES_BLOCK_SIZE, restored_block, bytes_read);

		for (size_t i = 0;i < bytes_read;i++) {
			restored_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		if (fwrite(restored_block, sizeof(unsigned char), bytes_read, fdec) != bytes_read) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

	}

	if (ferror(fenc)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (fenc) {
		if (fclose(fenc) != 0) {
			perror("fclose fenc");
		}
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0) {
			perror("fclose fdec");
			rc = -1;
		}
		fdec = NULL;
		if (rc != 0) remove(output);
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	SecureZeroMemory(restored_block, AES_BLOCK_SIZE);
	SecureZeroMemory(previous_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_ctr_encrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char nonce_ctr[AES_BLOCK_SIZE];
	size_t bytes_read = 0;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "Invalid arguments for AES encryption\n");
		goto cleanup;
	}

	f = fopen(input, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(f, (char*) iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "Input buffer not set\n");
		goto cleanup;
	}

	fenc = fopen(output, "wb");
	if (!fenc) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}

	if (RAND_bytes(nonce_ctr, AES_BLOCK_SIZE) != 1) {
		fprintf(stderr, "AES IV could not be initialized\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (fwrite(nonce_ctr, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	while ((bytes_read = fread(plaintext_block, sizeof(unsigned char), AES_BLOCK_SIZE, f)) > 0) {
		AES_encrypt(nonce_ctr, ciphertext_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			ciphertext_block[i] = ciphertext_block[i] ^ plaintext_block[i];
		}

		if (fwrite(ciphertext_block, sizeof(unsigned char), bytes_read, fenc) != bytes_read) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

		ctr_increment(nonce_ctr);
	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (f) {
		if (fclose(f) != 0) {
			perror("fclose f");
		}
		f = NULL;
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));
	
	if (fenc) {
		if (fclose(fenc) != 0) {
			perror("fclose fenc");
			rc = -1;
		}
		fenc = NULL;
		if (rc != 0) remove(output);
	}

	SecureZeroMemory(plaintext_block, AES_BLOCK_SIZE);
	SecureZeroMemory(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_ctr_decrypt_file(const AES_KEY* enc, const char* input, const char* output) {
	int rc = -1;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];
	unsigned char nonce_ctr[AES_BLOCK_SIZE];
	size_t bytes_read;
	unsigned char iobuf[4096];

	if (!enc || !input || !output) {
		fprintf(stderr, "Invalid arguments for AES decyrption\n");
		goto cleanup;
	}

	fenc = fopen(input, "rb");
	if (!fenc) {
		fprintf(stderr, "File intput could not be opened\n");
		goto cleanup;
	}

	fdec = fopen(output, "wb");
	if (!fdec) {
		fprintf(stderr, "File output could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(fdec, (char*) iobuf, _IOFBF, sizeof(iobuf)) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	if (fread(nonce_ctr, sizeof(unsigned char), AES_BLOCK_SIZE, fenc) != AES_BLOCK_SIZE) {
		fprintf(stderr, "AES IV could not be read\n");
		goto cleanup;
	}

	while ((bytes_read = fread(ciphertext_block, sizeof(unsigned char),
		AES_BLOCK_SIZE, fenc)) > 0) {
		AES_encrypt(nonce_ctr, restored_block, enc);

		for (size_t i = 0;i < bytes_read;i++) {
			restored_block[i] = restored_block[i] ^ ciphertext_block[i];
		}

		if (fwrite(restored_block, sizeof(unsigned char), bytes_read, fdec) != bytes_read) {
			fprintf(stderr, "Write error on putput file\n");
			goto cleanup;
		}

		ctr_increment(nonce_ctr);

	}

	if (ferror(fenc)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (fenc) {
		if (fclose(fenc) != 0) {
			perror("fclose fenc");
		}
		fenc = NULL;
	}

	if (fdec) {
		if (fclose(fdec) != 0) {
			perror("fclose fdec");
			rc = -1;
		}
		fdec = NULL;
		if (rc != 0) remove(output);
	}
	SecureZeroMemory(iobuf, sizeof(iobuf));

	SecureZeroMemory(restored_block, AES_BLOCK_SIZE);

	return rc;
}

int aes_save_master_key(const char* dir, const char* name, const char* password,
	const unsigned char* master_key, size_t key_len) { 
	int rc = -1;
	char* key_path = NULL;
	unsigned char* kek = NULL;
	unsigned char* salt = NULL;
	AES_KEY* kek_key = NULL;
	unsigned char* wrapped_key = NULL;

	if (!dir || !name || !password || !master_key || (key_len != AES_128_BYTES &&
		key_len != AES_192_BYTES && key_len != AES_256_BYTES)) {
		fprintf(stderr, "Invalid arguments for saving AES master key\n");
	}

	if (wcr_init_folder(dir) != 0) {
		fprintf(stderr, "Folder for AES master key could not be initialized\n");
		goto cleanup;
	}

	key_path = wcr_join_path(dir, name);
	if (!key_path) {
		fprintf(stderr, "Path could not be set\n");
		goto cleanup;
	}

	kek = (unsigned char*)malloc(sizeof(unsigned char) * key_len);
	if (!kek) {
		fprintf(stderr, "Master key could not be allocated\n");
		goto cleanup;
	}

	salt = (unsigned char*)malloc(sizeof(unsigned char) * MK_SALT_LEN);
	if (!salt) {
		fprintf(stderr, "Salt could not be allocated\n");
		goto cleanup;
	}

	if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, MK_SALT_LEN,
		MK_ITERATIONS, EVP_sha256(), (int)key_len, kek) != 1) {
		fprintf(stderr, "Error generating kek key\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (AES_set_encrypt_key(kek, (int) key_len * 8, kek_key) != 0) {
		fprintf(stderr, "Error setting AES key\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	wrapped_key = (unsigned char*)malloc(sizeof(unsigned char) 
		* ((int)key_len + MK_WRAP_OVERHEAD));
	if (!wrapped_key) {
		fprintf(stderr, "Error genrating wrapped key\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (AES_wrap_key(kek_key, NULL, wrapped_key, master_key, (int)key_len) != 1) {
		fprintf(stderr, "Error wrapping the master key\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (key_path) {
		free(key_path);
		key_path = NULL;
	}

	if (kek) {
		wcr_secure_wipe(kek, key_len);
		free(kek);
		kek = NULL;
	}

	if (salt) {
		free(salt);
		salt = NULL;
	}

	if (kek_key) {
		wcr_secure_wipe(kek_key, sizeof(AES_KEY));
		free(kek_key);
		kek_key = NULL;
	}
	if (wrapped_key) {
		wcr_secure_wipe(wrapped_key, ((int)key_len) + MK_WRAP_OVERHEAD);
		free(wrapped_key);
		wrapped_key = NULL;
	}

	return rc;
}

