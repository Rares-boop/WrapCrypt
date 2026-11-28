#include <internal/fsutil.h>

#include <Windows.h>
#include <direct.h>
#include <io.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int wcr_init_folder(const char* path) {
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

int wcr_commit_file(FILE** fp, const char* tmp_path, const char* final_path) {
	int rc = 0;

	if (!fp || !*fp || !tmp_path || !final_path) return -1;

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

void wcr_remove_stale_tmp(const char* dir, const char* pub_tmp_name,
	const char* priv_tmp_name) {
	if (!dir || !pub_tmp_name || !priv_tmp_name) return;

	char* pub_tmp = wcr_join_path(dir, pub_tmp_name);
	char* priv_tmp = wcr_join_path(dir, priv_tmp_name);

	if (pub_tmp)  (void)remove(pub_tmp);
	if (priv_tmp) (void)remove(priv_tmp);

	free(pub_tmp);
	free(priv_tmp);
}

