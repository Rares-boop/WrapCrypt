#ifndef WRAPCRYPT_INTERNAL_FSUTIL_H
#define WRAPCRYPT_INTERNAL_FSUTIL_H

/* Internal to wrapcrypt: not installed, not part of the public API. */

#include <stdio.h>
#include <stdint.h>

#define WCR_NAME_MAX 64

#ifdef __cplusplus
extern "C" {
#endif

	/* Creates the folder if it does not exist and marks it hidden.
	   Returns WCR_OK, WCR_ERR_ARGS or WCR_ERR_IO. */
	int wcr_init_folder(const char* path);

	/* Returns a malloc'd "base/name" or NULL. Caller frees. */
	char* wcr_join_path(const char* base, const char* suffix);

	/* Returns a malloc'd "base/name" + suffix or NULL. Caller frees. */
	char* wcr_join_path_suffix(const char* base, const char* name, const char* suffix);

	/* Flushes, commits to disk and closes *fp (always sets it to NULL),
	   then atomically renames tmp_path over final_path.
	   Returns WCR_OK, WCR_ERR_ARGS or WCR_ERR_IO. */
	int wcr_commit_file(FILE** fp, const char* tmp_path, const char* final_path);

	/* Best effort: removes dir/<name><suffix>.tmp left over from an interrupted save.
	   suffix may be "" when name is already the full file name. */
	void wcr_remove_stale_tmp(const char* dir, const char* name, const char* suffix);
	 
	/* Flushes the stdio buffer and forces the OS to write the file to disk.
	   Returns WCR_OK, WCR_ERR_ARGS or WCR_ERR_IO. */
	int wcr_flush_to_disk(FILE* fp);

	/* 1 if name is safe to use as a single file name inside a folder, 0 otherwise. */
	int wcr_valid_name(const char* name);

	/* Returns a heap copy of path + ".tmp". Caller frees. NULL on error. */
	char* wcr_tmp_path(const char* path);

	/* Returns the size of fp in *size and seeks back to the start.
	   Works past 2 GiB. Returns WCR_OK, WCR_ERR_ARGS or WCR_ERR_IO. */
	int wcr_file_size(FILE* fp, uint64_t* size);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_INTERNAL_FSUTIL_H */
