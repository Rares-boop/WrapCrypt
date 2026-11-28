
#include <wrapcrypt/legacy/des.h>
#include <wrapcrypt/common.h>
#include <stdio.h>
#include <Windows.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <string.h>

int set_des_key(DES_cblock* key, DES_key_schedule* schedule) {
	int rc = -1;
	int key_rc = -1;

	if (!key || !schedule) {
		fprintf(stderr, "Invalid arguments for setting the DES key\n");
		return -1;
	}


	if (DES_random_key(key) != 1) {
		fprintf(stderr, "PRNG failed to generate a secure key\n");
		goto cleanup;
	}

	if ((key_rc = DES_set_key_checked(key, schedule)) != 0) {
		if (key_rc == -1) {
			fprintf(stderr, "DES random key has incorrect parity\n");
		}
		else {
			fprintf(stderr, "DES key is weak\n");
		}
		goto cleanup;
	}

	rc = 0;

cleanup:
	if (rc != 0) {
		if (key) wcr_secure_wipe(key, DES_KEY_SZ);
		if (schedule) wcr_secure_wipe(schedule, DES_SCHEDULE_SZ);
	}

	return rc;
}

int des_cbc_encrypt_file(const DES_key_schedule* schedule, const char* input, const char* output) {
	int rc = -1;
	FILE* f = NULL, * fenc = NULL;

	unsigned char plaintext_block[DES_BLOCK_SIZE];
	unsigned char ciphertext_block[DES_BLOCK_SIZE];
	// previous ciphertext block that will be XOR with the plaintext before being encrypted
	unsigned char previous_block[DES_BLOCK_SIZE];
	unsigned char iv[DES_IV_SIZE];
	unsigned int bytes_read = 0;
	unsigned char bytes_filled = 0;
	unsigned char iobuf[4096];

	if (!schedule || !input || !output) {
		fprintf(stderr, "Invalid arguments for DES file encryption\n");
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

	if (RAND_bytes(iv, DES_IV_SIZE) != 1) {
		fprintf(stderr, "DES IV could not be initialized\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (fwrite(iv, sizeof(unsigned char), DES_IV_SIZE, fenc) != DES_IV_SIZE) {
		fprintf(stderr, "Write error on output file\n");
		goto cleanup;
	}

	memcpy_s(previous_block, DES_BLOCK_SIZE, iv, DES_IV_SIZE);
	while ((bytes_read = fread(plaintext_block,
		sizeof(unsigned char), DES_BLOCK_SIZE, f)) == DES_BLOCK_SIZE) {
		for (unsigned int i = 0;i < DES_BLOCK_SIZE;i++) {
			plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
		}

		DES_ecb_encrypt(&plaintext_block, &ciphertext_block, (DES_key_schedule*)schedule, DES_ENCRYPT);
		// save the previous block for next operation
		memcpy_s(previous_block, DES_BLOCK_SIZE, ciphertext_block, DES_BLOCK_SIZE);
		if (fwrite(ciphertext_block, sizeof(unsigned char), DES_BLOCK_SIZE, fenc) != DES_BLOCK_SIZE) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	bytes_filled = DES_BLOCK_SIZE - bytes_read;
	memset((unsigned char*)(plaintext_block + bytes_read), bytes_filled, bytes_filled);

	for (unsigned int i = 0;i < DES_BLOCK_SIZE;i++) {
		plaintext_block[i] = plaintext_block[i] ^ previous_block[i];
	}

	DES_ecb_encrypt(&plaintext_block, &ciphertext_block, (DES_key_schedule*)schedule, DES_ENCRYPT);

	if (fwrite(ciphertext_block, sizeof(unsigned char), DES_BLOCK_SIZE, fenc) != DES_BLOCK_SIZE) {
		fprintf(stderr, "Write error on output file\n");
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

	SecureZeroMemory(plaintext_block, DES_BLOCK_SIZE);

	return rc;
}

int des_cbc_decrypt_file(const DES_key_schedule* schedule, const char* input, const char* output) {
	int rc = -1;
	FILE* fenc = NULL, * fdec = NULL;

	unsigned char restored_block[DES_BLOCK_SIZE];
	unsigned char ciphertext_block[DES_BLOCK_SIZE];
	unsigned char previous_block[DES_BLOCK_SIZE];
	unsigned char iv[DES_IV_SIZE];
	unsigned int bytes_file_read = 0;
	unsigned long file_size = 0;
	long fsize = 0;
	unsigned long no_des_blocks = 0;
	unsigned long block_counter = 0;
	unsigned char pad = 0;
	unsigned char iobuf[4096];

	if (!schedule || !input || !output) {
		fprintf(stderr, "Invalid arguments for DES file decryption\n");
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

	if (file_size < DES_IV_SIZE + DES_BLOCK_SIZE ||
		(file_size - DES_IV_SIZE) % DES_BLOCK_SIZE != 0) {
		fprintf(stderr, "Invalid encrypted file size\n");
		goto cleanup;
	}

	no_des_blocks = (unsigned long)((file_size - DES_IV_SIZE) / DES_BLOCK_SIZE);

	if (fseek(fenc, 0, SEEK_SET) != 0) {
		fprintf(stderr, "Seek error on input file\n");
		goto cleanup;
	}

	if (fread(iv, sizeof(unsigned char), DES_IV_SIZE, fenc) != DES_IV_SIZE) {
		fprintf(stderr, "DES iv could not be read\n");
		goto cleanup;
	}

	memcpy_s(previous_block, DES_BLOCK_SIZE, iv, DES_IV_SIZE);
	while (block_counter < no_des_blocks - 1) {
		if (fread(ciphertext_block, sizeof(unsigned char), DES_BLOCK_SIZE, fenc) != DES_BLOCK_SIZE) {
			fprintf(stderr, "Read error on input file\n");
			goto cleanup;
		}

		DES_ecb_encrypt(&ciphertext_block, &restored_block, (DES_key_schedule*)schedule, DES_DECRYPT);

		for (unsigned int i = 0;i < DES_BLOCK_SIZE;i++) {
			restored_block[i] = restored_block[i] ^ previous_block[i];
		}

		memcpy_s(previous_block, DES_BLOCK_SIZE, ciphertext_block, DES_BLOCK_SIZE);

		if (fwrite(restored_block, sizeof(unsigned char), DES_BLOCK_SIZE, fdec) != DES_BLOCK_SIZE) {
			fprintf(stderr, "Write error on output file\n");
			goto cleanup;
		}

		block_counter += 1;
	}

	if ((bytes_file_read = fread(ciphertext_block, sizeof(unsigned char),
		DES_BLOCK_SIZE, fenc)) != DES_BLOCK_SIZE) {
		fprintf(stderr, "Read error on input file\n");
		goto cleanup;
	}

	DES_ecb_encrypt(&ciphertext_block, &restored_block, (DES_key_schedule*)schedule, DES_DECRYPT);

	for (unsigned int i = 0;i < DES_BLOCK_SIZE;i++) {
		restored_block[i] = restored_block[i] ^ previous_block[i];
	}

	pad = restored_block[DES_BLOCK_SIZE - 1];
	if (pad < 1 || pad > DES_BLOCK_SIZE) {
		fprintf(stderr, "Invalid padding\n");
		goto cleanup;
	}

	for (unsigned int i = DES_BLOCK_SIZE - pad;i < DES_BLOCK_SIZE;i++) {
		if (restored_block[i] != pad) {
			fprintf(stderr, "Invalid padding\n");
			goto cleanup;
		}
	}

	if (fwrite(restored_block, sizeof(unsigned char), DES_BLOCK_SIZE - pad, fdec) != DES_BLOCK_SIZE - pad) {
		fprintf(stderr, "Write error on output file\n");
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

	SecureZeroMemory(restored_block, DES_BLOCK_SIZE);

	return rc;
}

