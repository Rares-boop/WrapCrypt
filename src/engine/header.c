/* Engine file header: serialization (and, later, parsing). Format in engine_int.h. */
#include <internal/engine_int.h>
#include <string.h>

int wcr_write_header(FILE* f, HMAC_CTX* mac, const wcr_file_header* header) {
	int rc;
	unsigned char buffer[WCR_FILE_HEADER_MAX];
	size_t pos = 0;

	if (!f || !mac || !header) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memcpy(buffer + pos, WCR_FILE_MAGIC, WCR_FILE_MAGIC_LEN);
	pos += WCR_FILE_MAGIC_LEN;

	buffer[pos++] = WCR_FILE_VERSION;
	buffer[pos++] = (unsigned char)header->cipher;
	buffer[pos++] = (unsigned char)header->mode;
	buffer[pos++] = (unsigned char)header->mac_alg;
	buffer[pos++] = (unsigned char)header->key_type;

	if (header->key_type == WCR_KEY_TYPE_PASSWORD) {
		buffer[pos++] = (unsigned char)((header->iterations >> 24) & 0xFF);
		buffer[pos++] = (unsigned char)((header->iterations >> 16) & 0xFF);
		buffer[pos++] = (unsigned char)((header->iterations >> 8) & 0xFF);
		buffer[pos++] = (unsigned char)(header->iterations & 0xFF);
	}

	memcpy(buffer + pos, header->salt, WCR_FILE_SALT_LEN);
	pos += WCR_FILE_SALT_LEN;

	memcpy(buffer + pos, header->iv, WCR_AES_IV_LEN);
	pos += WCR_AES_IV_LEN;

	if (fwrite(buffer, sizeof(unsigned char), pos, f) != pos) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (HMAC_Update(mac, buffer, pos) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(buffer, WCR_FILE_HEADER_MAX);

	return rc;
}

int wcr_read_header(FILE* f, wcr_file_header* h,
	unsigned char raw[WCR_FILE_HEADER_MAX], size_t* raw_len) {
	size_t pos = 0;

	if (!f || !h || !raw || !raw_len) {
		return WCR_ERR_ARGS;
	}

	h->iterations = 0;

	if (fread(raw, sizeof(unsigned char), WCR_FILE_MAGIC_LEN + WCR_FILE_BYTE_FIELDS, f) != 
		WCR_FILE_MAGIC_LEN + WCR_FILE_BYTE_FIELDS) {
		return ferror(f) ? WCR_ERR_IO : WCR_ERR_FORMAT;
	}

	if (memcmp(raw + pos, WCR_FILE_MAGIC, WCR_FILE_MAGIC_LEN) != 0) {
		return WCR_ERR_FORMAT;
	}

	pos += WCR_FILE_MAGIC_LEN;

	if (raw[pos++] != WCR_FILE_VERSION) {
		return WCR_ERR_FORMAT;
	}

	h->cipher = raw[pos++];
	if (!wcr_cipher_allowed(h->cipher)) {
		return WCR_ERR_FORMAT;
	}

	h->mode = raw[pos++];
	if (wcr_mode_get(h->mode) == NULL) {
		return WCR_ERR_FORMAT;
	}

	h->mac_alg = raw[pos++];
	if (!wcr_mac_alg_allowed(h->mac_alg)) {
		return WCR_ERR_FORMAT;
	}

	if (raw[pos] != WCR_KEY_TYPE_KEY && raw[pos] != WCR_KEY_TYPE_PASSWORD) {
		return WCR_ERR_FORMAT;
	}

	h->key_type = raw[pos++];
	if (h->key_type == WCR_KEY_TYPE_PASSWORD) {
		if (fread(raw + pos, sizeof(unsigned char), 4, f) != 4) {
			return ferror(f) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		}

		h->iterations = ((unsigned int)raw[pos] << 24) | ((unsigned int)raw[pos + 1] << 16) |
			((unsigned int)raw[pos + 2] << 8) | (unsigned int)raw[pos + 3];

		if (h->iterations < WCR_FILE_MIN_ITERATIONS || h->iterations > WCR_FILE_MAX_ITERATIONS) {
			return WCR_ERR_FORMAT;
		}

		pos += 4;
	}

	if (fread(raw + pos, sizeof(unsigned char), WCR_FILE_SALT_LEN, f) != WCR_FILE_SALT_LEN) {
		return ferror(f) ? WCR_ERR_IO : WCR_ERR_FORMAT;
	}

	memcpy(h->salt, raw + pos, WCR_FILE_SALT_LEN);
	pos += WCR_FILE_SALT_LEN;

	if (fread(raw + pos, sizeof(unsigned char), WCR_AES_IV_LEN, f) != WCR_AES_IV_LEN) {
		return ferror(f) ? WCR_ERR_IO : WCR_ERR_FORMAT;
	}

	memcpy(h->iv, raw + pos, WCR_AES_IV_LEN);
	pos += WCR_AES_IV_LEN;

	*raw_len = pos;

	return WCR_OK;
}
