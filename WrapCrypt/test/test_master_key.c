/* wrapcrypt smoke test: password-protected master key (wcr_master_key_save / load). */
#include "test_util.h"

#include <wrapcrypt/masterkey.h>

#define MK_PW   "parola-master"
#define MK_FILE_LEN(k) (4 + 1 + 4 + 16 + 1 + (k) + 8)

static void mk_path(char* buf, size_t cap, const char* name) {
	snprintf(buf, cap, "%s/%s", MK_DIR, name);
}

/* Reads a whole file into a new buffer. Caller frees. */
static unsigned char* mk_slurp(const char* path, size_t* len) {
	FILE* f = fopen(path, "rb");
	unsigned char* buf = NULL;
	long size;

	*len = 0;
	if (!f) return NULL;
	if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
		fclose(f);
		return NULL;
	}
	buf = (unsigned char*)malloc((size_t)size + 1);
	if (buf) *len = fread(buf, 1, (size_t)size, f);
	fclose(f);
	return buf;
}

static int mk_write(const char* path, const unsigned char* data, size_t len) {
	FILE* f = fopen(path, "wb");
	if (!f) return -1;
	if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
	return fclose(f) == 0 ? 0 : -1;
}

/* Writes a modified copy of good[0..n) to dir/name: byte at off XOR x, or with extra bytes. */
static int mk_variant(const char* name, const unsigned char* good, size_t n,
	size_t off, unsigned char x, size_t new_len) {
	char p[256];
	unsigned char buf[128];
	if (n > sizeof(buf) || new_len > sizeof(buf)) return -1;
	memset(buf, 0x41, sizeof(buf));
	memcpy(buf, good, n);
	if (off < n) buf[off] ^= x;
	mk_path(p, sizeof(p), name);
	remove(p);
	return mk_write(p, buf, new_len);
}

static int all_zero_buf(const unsigned char* b, size_t n) {
	size_t i;
	for (i = 0; i < n; i++) if (b[i]) return 0;
	return 1;
}

void test_master_key(void) {
	static const size_t lens[] = { 16, 24, 32 };
	unsigned char key[32], out[32], guard[64];
	unsigned char* good = NULL;
	unsigned char* before = NULL;
	unsigned char* after = NULL;
	size_t ngood, nbefore, nafter, i, t;
	char p[256];
	char msg[128];
	int rc, ok;

	printf("\n== master key ==\n");
	MKDIR(MK_DIR);
	mk_path(p, sizeof(p), "k16"); remove(p);
	mk_path(p, sizeof(p), "k24"); remove(p);
	mk_path(p, sizeof(p), "k32"); remove(p);
	mk_path(p, sizeof(p), "dup"); remove(p);
	mk_path(p, sizeof(p), "bad"); remove(p);
	RAND_bytes(key, sizeof(key));

	/* ---------- argument checks ---------- */
	check(wcr_master_key_save(NULL, "k32", MK_PW, key, 32) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, NULL, MK_PW, key, 32) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, "k32", NULL, key, 32) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, "k32", MK_PW, NULL, 32) == WCR_ERR_ARGS,
		"master key save: NULL arguments -> ARGS");
	check(wcr_master_key_save(MK_DIR, "k32", "", key, 32) == WCR_ERR_ARGS,
		"master key save: empty password -> ARGS");
	check(wcr_master_key_save(MK_DIR, "k32", MK_PW, key, 20) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, "k32", MK_PW, key, 0) == WCR_ERR_ARGS,
		"master key save: key length other than 16/24/32 -> ARGS");
	check(wcr_master_key_save(MK_DIR, "../evil", MK_PW, key, 32) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, "a/b", MK_PW, key, 32) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, ".hidden", MK_PW, key, 32) == WCR_ERR_ARGS &&
		wcr_master_key_save(MK_DIR, "", MK_PW, key, 32) == WCR_ERR_ARGS,
		"master key save: unsafe names -> ARGS");
	check(!file_exists("evil"), "master key save: nothing written outside the folder");

	check(wcr_master_key_load(NULL, "k32", MK_PW, out, 32) == WCR_ERR_ARGS &&
		wcr_master_key_load(MK_DIR, NULL, MK_PW, out, 32) == WCR_ERR_ARGS &&
		wcr_master_key_load(MK_DIR, "k32", NULL, out, 32) == WCR_ERR_ARGS &&
		wcr_master_key_load(MK_DIR, "k32", MK_PW, NULL, 32) == WCR_ERR_ARGS &&
		wcr_master_key_load(MK_DIR, "../evil", MK_PW, out, 32) == WCR_ERR_ARGS,
		"master key load: NULL arguments and unsafe names -> ARGS");

	/* a rejected call must not touch the caller's buffer, even with a wrong key_len */
	memset(guard, 0xAA, sizeof(guard));
	check(wcr_master_key_load(MK_DIR, "k32", MK_PW, guard, 1000) == WCR_ERR_ARGS &&
		guard[0] == 0xAA && guard[63] == 0xAA,
		"master key load: bad key_len -> ARGS, out buffer untouched");

	check(wcr_master_key_load(MK_DIR, "k32", MK_PW, out, 32) == WCR_ERR_NOT_FOUND,
		"master key load: missing file -> NOT_FOUND");

	/* ---------- save + load, every key size ---------- */
	for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		char name[8];
		snprintf(name, sizeof(name), "k%u", (unsigned)lens[i]);
		memset(out, 0, sizeof(out));
		rc = wcr_master_key_save(MK_DIR, name, MK_PW, key, lens[i]);
		if (rc == WCR_OK) rc = wcr_master_key_load(MK_DIR, name, MK_PW, out, lens[i]);
		snprintf(msg, sizeof(msg), "master key: %u-byte key saves and loads back unchanged", (unsigned)lens[i]);
		check(rc == WCR_OK && memcmp(out, key, lens[i]) == 0, msg);
	}

	/* ---------- file format ---------- */
	mk_path(p, sizeof(p), "k32");
	good = mk_slurp(p, &ngood);
	check(good && ngood == MK_FILE_LEN(32) && memcmp(good, "WCRK", 4) == 0 && good[4] == 1 &&
		(((unsigned)good[5] << 24) | ((unsigned)good[6] << 16) | ((unsigned)good[7] << 8) | good[8]) == 600000 &&
		good[25] == 32,
		"master key: file is WCRK | v1 | 600000 (BE) | salt | key_len | wrapped key");

	/* same key twice: different salt, different file */
	rc = wcr_master_key_save(MK_DIR, "dup", MK_PW, key, 32);
	mk_path(p, sizeof(p), "dup");
	before = mk_slurp(p, &nbefore);
	check(rc == WCR_OK && good && before && nbefore == ngood && memcmp(good + 9, before + 9, 16) != 0 &&
		memcmp(good, before, ngood) != 0, "master key: saving the same key twice uses a new salt");

	/* ---------- refuses to overwrite ---------- */
	rc = wcr_master_key_save(MK_DIR, "dup", "alta-parola", key, 16);
	after = mk_slurp(p, &nafter);
	check(rc == WCR_ERR_EXISTS && before && after && nafter == nbefore && memcmp(before, after, nbefore) == 0,
		"master key save: existing file -> EXISTS, file untouched");
	free(after); after = NULL;

	/* ---------- wrong password: AUTH, out wiped, the key file is NOT deleted ---------- */
	memset(out, 0x55, sizeof(out));
	rc = wcr_master_key_load(MK_DIR, "dup", "parola-gresita", out, 32);
	after = mk_slurp(p, &nafter);
	check(rc == WCR_ERR_AUTH, "master key load: wrong password -> AUTH");
	check(all_zero_buf(out, 32), "master key load: out is wiped on a wrong password");
	check(after && nafter == nbefore && memcmp(before, after, nbefore) == 0,
		"master key load: a failed load leaves the key file on disk, unchanged");
	free(after); after = NULL;
	free(before); before = NULL;

	check(wcr_master_key_load(MK_DIR, "k32", MK_PW, out, 16) == WCR_ERR_FORMAT,
		"master key load: key_len different from the file -> FORMAT");

	/* ---------- modified files ---------- */
	if (good && ngood == MK_FILE_LEN(32)) {
		check(mk_variant("bad", good, ngood, 0, 0x01, ngood) == 0 &&
			wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_FORMAT,
			"master key load: bad magic -> FORMAT");
		check(mk_variant("bad", good, ngood, 4, 0x03, ngood) == 0 &&
			wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_FORMAT,
			"master key load: unknown version -> FORMAT");

		/* iterations below 100000 and above 10000000 */
		{
			unsigned char low[MK_FILE_LEN(32)], high[MK_FILE_LEN(32)];
			memcpy(low, good, ngood);
			memcpy(high, good, ngood);
			low[5] = 0x00; low[6] = 0x00; low[7] = 0x03; low[8] = 0xE8;         /* 1000 */
			high[5] = 0xFF; high[6] = 0xFF; high[7] = 0xFF; high[8] = 0xFF;      /* 4294967295 */
			mk_path(p, sizeof(p), "bad");
			check(mk_write(p, low, ngood) == 0 &&
				wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_FORMAT,
				"master key load: iterations below the minimum -> FORMAT");
			check(mk_write(p, high, ngood) == 0 &&
				wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_FORMAT,
				"master key load: iterations above the maximum -> FORMAT (no endless KDF)");
		}

		check(mk_variant("bad", good, ngood, ngood - 1, 0x01, ngood) == 0 &&
			wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_AUTH,
			"master key load: modified wrapped key -> AUTH");
		check(mk_variant("bad", good, ngood, 12, 0x01, ngood) == 0 &&
			wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_AUTH,
			"master key load: modified salt -> AUTH");
		check(mk_variant("bad", good, ngood, ngood, 0, ngood + 1) == 0 &&
			wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) == WCR_ERR_FORMAT,
			"master key load: trailing data -> FORMAT");

		/* every truncation */
		ok = 1;
		for (t = 0; t < ngood; t++) {
			if (mk_variant("bad", good, ngood, ngood, 0, t) != 0 ||
				wcr_master_key_load(MK_DIR, "bad", MK_PW, out, 32) != WCR_ERR_FORMAT) ok = 0;
		}
		check(ok, "master key load: every truncation -> FORMAT");
	}
	else {
		check(0, "master key load: modified file tests (no reference file)");
	}

	free(good);
	wcr_secure_wipe(key, sizeof(key));
	wcr_secure_wipe(out, sizeof(out));
	mk_path(p, sizeof(p), "k16"); remove(p);
	mk_path(p, sizeof(p), "k24"); remove(p);
	mk_path(p, sizeof(p), "k32"); remove(p);
	mk_path(p, sizeof(p), "dup"); remove(p);
	mk_path(p, sizeof(p), "bad"); remove(p);
}
