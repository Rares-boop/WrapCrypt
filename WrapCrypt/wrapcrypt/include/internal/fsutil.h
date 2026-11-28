#ifndef WRAPCRYPT_INTERNAL_FSUTIL_H
#define WRAPCRYPT_INTERNAL_FSUTIL_H

/* Internal to wrapcrypt: not installed, not part of the public API. */

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

	/* Creates the folder if it does not exist and marks it hidden. 0 on success. */
	int wcr_init_folder(const char* path);

	/* Returns a malloc'd "base/name" or NULL. Caller frees. */
	char* wcr_join_path(const char* base, const char* suffix);

	/* Flushes, commits to disk and closes *fp (always sets it to NULL),
   then atomically renames tmp_path over final_path. 0 on success. */
	int wcr_commit_file(FILE** fp, const char* tmp_path, const char* final_path);

	/* Removes leftover temporary files from an interrupted save. */
	void wcr_remove_stale_tmp(const char* dir, const char* pub_tmp_name,
		const char* priv_tmp_name);


#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_INTERNAL_FSUTIL_H */

