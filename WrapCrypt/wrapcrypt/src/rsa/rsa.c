#include <wrapcrypt/rsa.h>

typedef enum { KEY_OK, KEY_MISSING, KEY_ERROR } key_status;

static int init_rsa_folder(const char* path) {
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
	size_t total = strlen(base) + 1 + strlen(suffix) + 1;
	char* p = (char*)malloc(total);
	if (!p) return NULL;
	snprintf(p, total, "%s/%s", base, suffix);
	return p;
}

static void remove_stale_tmp(const char* path) {
	char* pub_tmp = join_path(path, RSA_PUB  ".tmp");
	char* priv_tmp = join_path(path, RSA_PRIV ".tmp");

	if (pub_tmp)  (void)remove(pub_tmp);
	if (priv_tmp) (void)remove(priv_tmp);

	free(pub_tmp);
	free(priv_tmp);
}

void clear_rsa_password(char** password) {
	if (!password || !*password) {
		return;
	}

	SecureZeroMemory(*password, strlen(*password) + 1);

	free(*password);
	*password = NULL;
}

void rsa_free_key(RSA** key) {
	if (!key || !*key) return;
	RSA_free(*key);
	*key = NULL;
}

static RSA* check_folder(const char* path, char** password, key_status* status) {
	char* priv_path = NULL;
	FILE* fpriv = NULL;
	RSA* rsa_keypair = NULL;
	*status = KEY_ERROR;

	if (!path || !password || !*password) {
		fprintf(stderr, "Path or password not set\n");
		goto cleanup;
	}

	priv_path = join_path(path, RSA_PRIV);
	if (!priv_path) {
		perror("Path in the RSA folder not allocated");
		goto cleanup;
	}

	// the RSA private key also contains the exponents for the public key
	fpriv = fopen(priv_path, "rb");
	if (!fpriv) {
		if (errno == ENOENT) {
			*status = KEY_MISSING;
		}
		else {
			perror("Private key file could not be opened");
		}
		goto cleanup;
	}

	rsa_keypair = PEM_read_RSAPrivateKey(fpriv, &rsa_keypair, NULL, *password);
	if (!rsa_keypair) {
		fprintf(stderr, "Private key could not be read from the pem file\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	*status = KEY_OK;

cleanup:
	if (fpriv) {
		fclose(fpriv);
		fpriv = NULL;
	}

	free(priv_path);
	priv_path = NULL;

	return rsa_keypair;
}

static int save_rsa_keypair(RSA* rsa_keypair, const char* path, char** password) {
	int rc = -1;
	char* pub_path = NULL;
	char* priv_path = NULL;
	char* pub_tmp = NULL;
	char* priv_tmp = NULL;
	FILE* fpub = NULL;
	FILE* fpriv = NULL;
	EVP_PKEY* pkey = NULL;

	pub_path = join_path(path, RSA_PUB);
	priv_path = join_path(path, RSA_PRIV);
	pub_tmp = join_path(path, RSA_PUB  ".tmp");
	priv_tmp = join_path(path, RSA_PRIV ".tmp");
	if (!pub_path || !priv_path || !pub_tmp || !priv_tmp) {
		perror("Path for saving could not be allocated");
		goto cleanup;
	}

	fpub = fopen(pub_tmp, "wb");
	if (!fpub) {
		perror("Public key file could not be opened");
		goto cleanup;
	}

	if (!PEM_write_RSAPublicKey(fpub, (const RSA*)rsa_keypair)) {
		fprintf(stderr, "Public RSA key could not be written to disk\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	fpriv = fopen(priv_tmp, "wb");
	if (!fpriv) {
		perror("Private key file could not be opened");
		goto cleanup;
	}

	pkey = EVP_PKEY_new();
	if (!pkey || !EVP_PKEY_set1_RSA(pkey, rsa_keypair)) {
		fprintf(stderr, "RSA key could not be wrapped\n");
		ERR_print_errors_fp(stderr);
		goto cleanup;
	}

	/* PEM_write_RSAPrivateKey() uses MD5 for AES-256 CBC key generation
		D1 = MD5(password || salt)
		D2 = MD5(D1 || password || salt)
		aes_key = D1 || D2
		Change to PEM_write_PKCS8PrivateKey() for PBKDF2
	 */

	if (!PEM_write_PKCS8PrivateKey(fpriv, pkey, EVP_aes_256_cbc(),
		*password, (int)strlen(*password), NULL, NULL)) {
		fprintf(stderr, "Private RSA key could not be written to disk\n");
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
			rc = -1;
		}
		fpub = NULL;
	}

	if (fpriv) {
		if (fclose(fpriv) != 0) {
			perror("fclose priv");
			rc = -1;
		}
		fpriv = NULL;
	}

	if (rc != 0) {
		if (pub_tmp)  (void)remove(pub_tmp);
		if (priv_tmp) (void)remove(priv_tmp);
	}

	free(pub_path);
	pub_path = NULL;

	free(priv_path);
	priv_path = NULL;

	free(pub_tmp);
	pub_tmp = NULL;

	free(priv_tmp);
	priv_tmp = NULL;

	return rc;
}

static RSA* get_keypair(int bits, const char* path, char** password) {
	key_status status;
	RSA* rsa_keypair = check_folder(path, password, &status);

	if (status == KEY_OK)    return rsa_keypair;
	if (status == KEY_ERROR) return NULL;

	if (bits < RSA_MIN_SIZE) {
		fprintf(stderr, "RSA key size too small (min %d)\n", RSA_MIN_SIZE);
		return NULL;
	}

	//RSA_F4 public exponent for RSA key generation (e which in our case is 65537)
	BIGNUM* e = BN_new();
	rsa_keypair = RSA_new();
	if (!e || !rsa_keypair ||
		!BN_set_word(e, RSA_F4) ||
		!RSA_generate_key_ex(rsa_keypair, bits, e, NULL)) {
		fprintf(stderr, "Key could not be generated\n");
		ERR_print_errors_fp(stderr);
		BN_free(e);
		rsa_free_key(&rsa_keypair);
		return NULL;
	}
	BN_free(e);

	if (save_rsa_keypair(rsa_keypair, path, password) != 0) {
		fprintf(stderr, "Key could not be saved on disk\n");
		rsa_free_key(&rsa_keypair);

		return NULL;
	}

	return rsa_keypair;
}

int load_rsa_keys(RSA** rsa_keypair, int bits, const char* path, char** password) {
	int rc = -1;

	if (!rsa_keypair || !path || !password || !*password) {
		fprintf(stderr, "Keypair or other necessary arguments not provided\n");
		goto cleanup;
	}

	// create the folder where the rsa key will be stored
	if (init_rsa_folder(path) != 0) {
		fprintf(stderr, "Folder could not be created\n");
		goto cleanup;
	}

	remove_stale_tmp(path);

	*rsa_keypair = get_keypair(bits, path, password);
	if (!*rsa_keypair) {
		fprintf(stderr, "Keys could not be loaded or generated\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	clear_rsa_password(password);
	return rc;
}


