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

	memcpy(buffer + pos, header->iv, AES_IV_LEN);
	pos += AES_IV_LEN;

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
