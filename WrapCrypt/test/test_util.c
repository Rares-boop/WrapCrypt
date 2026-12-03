/* Shared helpers for the wrapcrypt smoke test. */
#include "test_util.h"

int g_fail = 0;

void check(int ok, const char* what) {
	printf("[%s] %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) g_fail++;
}

/* ---------- file helpers ---------- */

int write_random_file(const char* path, size_t size) {
	unsigned char buf[4096];
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	while (size > 0) {
		size_t n = size < sizeof(buf) ? size : sizeof(buf);
		if (RAND_bytes(buf, (int)n) != 1 || fwrite(buf, 1, n, f) != n) { fclose(f); return -1; }
		size -= n;
	}
	return fclose(f) == 0 ? 0 : -1;
}

int files_equal(const char* a, const char* b) {
	FILE* fa = fopen(a, "rb");
	FILE* fb = fopen(b, "rb");
	int eq = (fa && fb);
	while (eq) {
		int ca = fgetc(fa), cb = fgetc(fb);
		if (ca != cb) eq = 0;
		if (ca == EOF || cb == EOF) break;
	}
	if (fa) fclose(fa);
	if (fb) fclose(fb);
	return eq;
}

/* Copies src to dst minus the last byte (a ciphertext with an invalid length). */
int truncate_copy(const char* src, const char* dst) {
	FILE* fs = fopen(src, "rb");
	FILE* fd;
	long size;
	int c;
	if (!fs) return -1;
	fseek(fs, 0, SEEK_END);
	size = ftell(fs);
	fseek(fs, 0, SEEK_SET);
	fd = fopen(dst, "wb");
	if (!fd) { fclose(fs); return -1; }
	while (size-- > 1 && (c = fgetc(fs)) != EOF) fputc(c, fd);
	fclose(fs);
	return fclose(fd) == 0 ? 0 : -1;
}

void remove_key_files(const char* dir, const char* pub, const char* priv) {
	char p[512];
	snprintf(p, sizeof(p), "%s/%s", dir, pub);  remove(p);
	snprintf(p, sizeof(p), "%s/%s", dir, priv); remove(p);
}

const size_t SIZES[] = { 0, 1, 7, 8, 9, 15, 16, 17, 1000, 4096, 100000 };
const size_t NSIZES = sizeof(SIZES) / sizeof(SIZES[0]);

/* Flips one bit in the last byte of a file (inside the wrapped key). */
int flip_last_byte(const char* path) {
	FILE* f = fopen(path, "r+b");
	int c;
	if (!f) return -1;
	if (fseek(f, -1, SEEK_END) != 0 || (c = fgetc(f)) == EOF || fseek(f, -1, SEEK_END) != 0) { fclose(f); return -1; }
	fputc(c ^ 0x01, f);
	return fclose(f) == 0 ? 0 : -1;
}

int file_exists(const char* path) {
	FILE* f = fopen(path, "rb");
	if (!f) return 0;
	fclose(f);
	return 1;
}

int all_zero(const unsigned char* b, size_t n) {
	size_t i;
	for (i = 0; i < n; i++) if (b[i]) return 0;
	return 1;
}

/* 1 if the first n bytes of b, as lowercase hex, equal hex */
int eq_hex(const unsigned char* b, size_t n, const char* hex) {
	char s[2 * WCR_HASH_MAX_SIZE + 1];
	size_t i;
	if (n > WCR_HASH_MAX_SIZE || strlen(hex) != 2 * n) return 0;
	for (i = 0; i < n; i++) snprintf(s + 2 * i, 3, "%02x", b[i]);
	return strcmp(s, hex) == 0;
}

size_t from_hex(const char* hex, unsigned char* out, size_t cap) {
	size_t n = 0;
	unsigned int b;
	while (hex[0] && hex[1] && n < cap) {
		if (sscanf(hex, "%2x", &b) != 1) return 0;
		out[n++] = (unsigned char)b;
		hex += 2;
	}
	return n;
}
