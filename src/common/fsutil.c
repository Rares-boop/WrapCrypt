#define _POSIX_C_SOURCE 200809L

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#define WCR_TMP_SUFFIX ".tmp"

#include <internal/fsutil.h>
#include <wrapcrypt/common.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>

#ifdef _WIN32
#include <io.h>
#include <Windows.h>
#include <direct.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

int wcr_init_folder(const char* path) {
	int created;

	if (path == NULL) {
		return WCR_ERR_ARGS;
	}

#ifdef _WIN32
	created = (_mkdir(path) == 0);
#else
	/* 0700: only the owner can list, read or enter the folder */
	created = (mkdir(path, 0700) == 0);
#endif

	if (!created && errno != EEXIST) {
		return WCR_ERR_IO;
	}

#ifdef _WIN32
	/* hide only a folder we created; never touch an existing folder of the caller */
	if (created) {
		DWORD attrs = GetFileAttributesA(path);
		if (attrs != INVALID_FILE_ATTRIBUTES)
			SetFileAttributesA(path, attrs | FILE_ATTRIBUTE_HIDDEN);
	}
#endif

	return WCR_OK;
}

char* wcr_join_path(const char* base, const char* suffix) {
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

char* wcr_join_path_suffix(const char* base, const char* name, const char* suffix) {
	size_t base_len, name_len, suffix_len;
	char* p;

	if (!base || !name || !suffix) return NULL;

	base_len = strlen(base);
	name_len = strlen(name);
	suffix_len = strlen(suffix);

	/* total = base_len + 1 ('/') + name_len + suffix_len + 1 ('\0') */
	if (base_len > SIZE_MAX - 2 ||
		name_len > SIZE_MAX - 2 - base_len ||
		suffix_len > SIZE_MAX - 2 - base_len - name_len) {
		return NULL;
	}

	p = (char*)malloc(base_len + 1 + name_len + suffix_len + 1);
	if (!p) return NULL;

	memcpy(p, base, base_len);
	p[base_len] = '/';
	memcpy(p + base_len + 1, name, name_len);
	memcpy(p + base_len + 1 + name_len, suffix, suffix_len + 1);   /* +1 copies the '\0' */

	return p;
}

int wcr_flush_to_disk(FILE* fp) {
	if (!fp) return WCR_ERR_ARGS;

	if (fflush(fp) != 0) {
		return WCR_ERR_IO;
	}

#ifdef _WIN32
	if (_commit(_fileno(fp)) != 0) {
		return WCR_ERR_IO;
	}
#elif defined(__APPLE__)
	/* fsync on macOS does not flush the drive cache; F_FULLFSYNC does.
	   Some file systems don't support it, so fall back to fsync. */
	if (fcntl(fileno(fp), F_FULLFSYNC) != 0 && fsync(fileno(fp)) != 0) {
		return WCR_ERR_IO;
	}
#else
	if (fsync(fileno(fp)) != 0) {
		return WCR_ERR_IO;
	}
#endif

	return WCR_OK;
}

int wcr_commit_file(FILE** fp, const char* tmp_path, const char* final_path) {
	int rc = WCR_OK;

	if (!fp || !*fp || !tmp_path || !final_path) return WCR_ERR_ARGS;

	if (wcr_flush_to_disk(*fp) != WCR_OK) rc = WCR_ERR_IO;
	if (fclose(*fp) != 0) rc = WCR_ERR_IO;
	*fp = NULL;
	if (rc < 0) return rc;

#ifdef _WIN32
	if (!MoveFileExA(tmp_path, final_path,
		MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
		return WCR_ERR_IO;
	}
#else
	/* rename() atomically replaces final_path on POSIX */
	if (rename(tmp_path, final_path) != 0) {
		return WCR_ERR_IO;
	}
	/* TODO: fsync the parent directory so the rename itself survives a crash */
#endif

	return WCR_OK;
}

void wcr_remove_stale_tmp(const char* dir, const char* name, const char* suffix) {
	char* path = NULL;
	char* tmp = NULL;

	if (!dir || !name || !suffix) return;

	path = wcr_join_path_suffix(dir, name, suffix);
	if (!path) return;

	tmp = wcr_tmp_path(path);
	if (tmp) (void)remove(tmp);

	free(tmp);
	tmp = NULL;

	free(path);
	path = NULL;
}

int wcr_valid_name(const char* name) {
	size_t len, i;

	if (!name) return 0;

	len = strlen(name);
	if (len == 0 || len > WCR_NAME_MAX) return 0;

	/* no hidden files, no "." or ".." */
	if (name[0] == '.') return 0;

	/* only letters, digits, '-', '_', '.' */
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (!isalnum(c) && c != '-' && c != '_' && c != '.') return 0;
	}

	return 1;
}

char* wcr_tmp_path(const char* path) {
	size_t path_len, total;
	char* tmp;

	if (!path || path[0] == '\0') {
		return NULL;
	}

	path_len = strlen(path);
	if (path_len > SIZE_MAX - sizeof(WCR_TMP_SUFFIX)) {
		return NULL;
	}

	total = path_len + sizeof(WCR_TMP_SUFFIX);   /* sizeof includes the '\0' */
	tmp = (char*)malloc(total);
	if (!tmp) {
		return NULL;
	}

	memcpy(tmp, path, path_len);
	memcpy(tmp + path_len, WCR_TMP_SUFFIX, sizeof(WCR_TMP_SUFFIX));

	return tmp;
}

int wcr_file_size(FILE* fp, uint64_t* size) {
#ifdef _WIN32
	__int64 pos;
#else
	off_t pos;
#endif

	if (!fp || !size) return WCR_ERR_ARGS;

#ifdef _WIN32
	if (_fseeki64(fp, 0, SEEK_END) != 0) return WCR_ERR_IO;
	pos = _ftelli64(fp);
	if (pos < 0) return WCR_ERR_IO;
	if (_fseeki64(fp, 0, SEEK_SET) != 0) return WCR_ERR_IO;
#else
	if (fseeko(fp, 0, SEEK_END) != 0) return WCR_ERR_IO;
	pos = ftello(fp);
	if (pos < 0) return WCR_ERR_IO;
	if (fseeko(fp, 0, SEEK_SET) != 0) return WCR_ERR_IO;
#endif

	* size = (uint64_t)pos;
	return WCR_OK;
}
