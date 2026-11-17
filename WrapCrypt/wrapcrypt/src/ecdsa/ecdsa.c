#include <wrapcrypt/ecdsa.h>

#include <openssl/pem.h>
#include <Windows.h>
#include <openssl/err.h>
#include <io.h>
#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static int init_folder(const char* path) {
	if (path == NULL) {
		return -1;
	}

	if (_mkdir(path) != 0) {
		if (errno != EEXIST) {
			perror("_mkdir");
			return -1;
		}
	}

	DWORD attrs = GetFileAttributesA(path);
	if (attrs != INVALID_FILE_ATTRIBUTES)
		SetFileAttributesA(path, attrs | FILE_ATTRIBUTE_HIDDEN);

	return 0;
}

static int commit_file(FILE** fp, const char* tmp_path, const char* final_path) {
	int rc = 0;

	if (fflush(*fp) != 0) { perror("fflush");  rc = -1; }
	if (!rc && _commit(_fileno(*fp))) { perror("_commit"); rc = -1; }
	if (fclose(*fp) != 0) { perror("fclose");  rc = -1; }
	*fp = NULL;
	if (rc) return -1;

	if (!MoveFileExA(tmp_path, final_path,
		MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
		fprintf(stderr, "MoveFileExA failed: %lu\n", GetLastError());
		return -1;
	}
	return 0;
}

static char* join_path(const char* base, const char* suffix) {
	if (!base || !suffix) return NULL;

	size_t total = strlen(base) + 1 + strlen(suffix) + 1;
	char* p = (char*)malloc(total);
	if (!p) return NULL;

	int n = snprintf(p, total, "%s/%s", base, suffix);
	if (n < 0 || (size_t)n >= total) {
		free(p);
		return NULL;
	}

	return p;
}

static void remove_stale_tmp(const char* path, const char* pub_tmp_name, const char* priv_tmp_name) {
	if (!path || !pub_tmp_name || !priv_tmp_name) return;

	char* pub_tmp = join_path(path, pub_tmp_name);
	char* priv_tmp = join_path(path, priv_tmp_name);

	if (pub_tmp)  (void)remove(pub_tmp);
	if (priv_tmp) (void)remove(priv_tmp);

	free(pub_tmp);
	free(priv_tmp);
}

static EC_KEY* check_folder(const char* path, const char* password, key_status* status) {
	EC_KEY* ec_keypair = NULL;
	char* priv_path = NULL;
	FILE* fpriv = NULL;
	*status = KEY_ERROR;

	if (!path || !password) {
		fprintf(stderr, "Path or password not set\n");
		goto cleanup;
	}

	priv_path = join_path(path, ECDSA_PRIV);
	if (!priv_path) {
		perror("Path in the ECDSA folder could not be allocated");
		goto cleanup;
	}

	fpriv = fopen(priv_path, "rb");
	if (!fpriv) {
		if (errno == ENOENT) {
			*status = KEY_MISSING;
		}
		else {
			perror("Private key could not be opened");
		}
		goto cleanup;
	}

	ec_keypair = PEM_read_ECPrivateKey(fpriv, &ec_keypair, NULL, (void*)password);

	if (!ec_keypair) {
		fprintf(stderr, "Private key could not be read from the pem file\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	*status = KEY_OK;

cleanup:
	if (fpriv) {
		if (fclose(fpriv) != 0) {
			perror("fclose priv");
		}
		fpriv = NULL;
	}

	free(priv_path);
	priv_path = NULL;

	return ec_keypair;
}

static int save_ec_keypair(EC_KEY* ec_keypair, const char* path, const char* password) {
	int rc = -1;
	char* pub_path = NULL;
	char* pub_tmp = NULL;
	char* priv_path = NULL;
	char* priv_tmp = NULL;
	FILE* fpub = NULL, * fpriv = NULL;
	EVP_PKEY* pkey = NULL;

	if (!ec_keypair || !path || !password || strlen(password) == 0) {
		fprintf(stderr, "Invalid arguments for saving the EC key\n");
		goto cleanup;
	}

	pub_path = join_path(path, ECDSA_PUB);
	pub_tmp = join_path(path, ECDSA_PUB ".tmp");

	if (!pub_path || !pub_tmp) {
		fprintf(stderr, "Path for saving could not be allocated\n");
		goto cleanup;
	}

	fpub = fopen(pub_tmp, "wb");
	if (!fpub) {
		fprintf(stderr, "Public key file could not be opened\n");
		goto cleanup;
	}

	if (!PEM_write_EC_PUBKEY(fpub, ec_keypair)) {
		fprintf(stderr, "Public ECDSA key could not be written to disk\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	priv_path = join_path(path, ECDSA_PRIV);
	priv_tmp = join_path(path, ECDSA_PRIV ".tmp");

	if (!priv_path || !priv_tmp) {
		fprintf(stderr, "Path for saving could not be allocated\n");
		goto cleanup;
	}

	fpriv = fopen(priv_tmp, "wb");
	if (!fpriv) {
		fprintf(stderr, "Private key file could not be opened\n");
		goto cleanup;
	}

	pkey = EVP_PKEY_new();
	if (!pkey || !EVP_PKEY_set1_EC_KEY(pkey, ec_keypair)) {
		fprintf(stderr, "EC key could not be wrapped\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	/* PEM_write_ECPrivateKey() uses MD5 for AES-256 CBC key generation
		D1 = MD5(password || salt)
		D2 = MD5(D1 || password || salt)
		aes_key = D1 || D2
		Change to PEM_write_PKCS8PrivateKey() for PBKDF2
	 */

	if (!PEM_write_PKCS8PrivateKey(fpriv, pkey, EVP_aes_256_cbc(),
		(char*)password, (int)strlen(password), NULL, NULL)) {
		fprintf(stderr, "Private EC key could not be written to disk\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	if (commit_file(&fpub, pub_tmp, pub_path) != 0) goto cleanup;
	if (commit_file(&fpriv, priv_tmp, priv_path) != 0) goto cleanup;

	rc = 0;

cleanup:
	EVP_PKEY_free(pkey);
	pkey = NULL;

	if (fpub) {
		if (fclose(fpub) != 0) {
			perror("fclose pub");
		}
		fpub = NULL;
	}

	if (fpriv) {
		if (fclose(fpriv) != 0) {
			perror("fclose priv");
		}
		fpriv = NULL;
	}

	if (rc != 0) {
		if (pub_tmp) remove(pub_tmp);
		if (priv_tmp) remove(priv_tmp);
	}

	free(pub_path);
	pub_path = NULL;

	free(pub_tmp);
	pub_tmp = NULL;

	free(priv_path);
	priv_path = NULL;

	free(priv_tmp);
	priv_tmp = NULL;

	return rc;
}

int generate_ec_keypair(EC_KEY** ec_keypair, int nid) {
	if (!ec_keypair || *ec_keypair || nid <= 0) {
		fprintf(stderr, "Invalid arguments for getting the EC key\n");
		return -1;
	}

	*ec_keypair = EC_KEY_new_by_curve_name(nid);
	if (!*ec_keypair) {
		fprintf(stderr, "EC key group could not be generated\n");
		ERR_print_errors_fp(stderr);

		return -1;
	}

	if (EC_KEY_generate_key(*ec_keypair) != 1) {
		fprintf(stderr, "EC keypair could not be generated\n");
		ERR_print_errors_fp(stderr);

		EC_KEY_free(*ec_keypair);
		*ec_keypair = NULL;

		return -1;
	}

	return 0;
}

static EC_KEY* get_ec_keypair(int nid, const char* path, const char* password, key_status* out_status) {
	key_status status = KEY_ERROR;
	EC_KEY* ec_keypair = NULL;

	if (nid <= 0 || !path || !password) {
		fprintf(stderr, "Invalid arguments for getting the EC key\n");
		goto cleanup;
	}

	ec_keypair = check_folder(path, password, &status);

	if (status == KEY_ERROR) {
		goto cleanup;
	}

	if (status == KEY_OK) {
		if (EC_GROUP_get_curve_name(EC_KEY_get0_group(ec_keypair)) != nid) {
			fprintf(stderr, "Stored EC key is on a different curve\n");
			EC_KEY_free(ec_keypair);
			ec_keypair = NULL;
			status = KEY_ERROR;
		}
		else if (EC_KEY_check_key(ec_keypair) != 1) {
			fprintf(stderr, "Stored EC key is invalid\n");
			ERR_print_errors_fp(stderr);
			EC_KEY_free(ec_keypair);
			ec_keypair = NULL;
			status = KEY_ERROR;
		}
		goto cleanup;
	}

	if (generate_ec_keypair(&ec_keypair, nid) != 0) {
		fprintf(stderr, "Key generation error\n");
		status = KEY_ERROR;

		goto cleanup;
	}

	status = KEY_CREATED;

cleanup:
	if (out_status) *out_status = status;
	return ec_keypair;
}

int load_ec_keypair(EC_KEY** ec_keypair, int nid, const char* path,
	const char* password, key_status* out_status) {
	int rc = -1;
	key_status status = KEY_ERROR;

	if (!ec_keypair || *ec_keypair || !path || !password || strlen(password) == 0) {
		fprintf(stderr, "Invalid arguments for loading the EC keypair\n");
		if (out_status) *out_status = KEY_ERROR;

		return -1;
	}

	if (init_folder(path) != 0) {
		fprintf(stderr, "Folder for ec keypair could not be initialized\n");
		goto cleanup;
	}

	remove_stale_tmp(path, ECDSA_PUB ".tmp", ECDSA_PRIV ".tmp");

	*ec_keypair = get_ec_keypair(nid, path, password, &status);
	if (!*ec_keypair) {
		fprintf(stderr, "Keys could not be loaded or generated\n");
		goto cleanup;
	}

	if (status == KEY_CREATED) {
		if (save_ec_keypair(*ec_keypair, path, password) != 0) {
			fprintf(stderr, "Keys could not be saved on disk\n");
			status = KEY_ERROR;

			goto cleanup;
		}
	}

	rc = 0;

cleanup:
	if (ec_keypair && *ec_keypair && rc != 0) {
		EC_KEY_free(*ec_keypair);
		*ec_keypair = NULL;
	}

	if (out_status) *out_status = status;
	return rc;
}


