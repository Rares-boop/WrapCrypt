/* wrapcrypt smoke test: common (return codes). */
#include "test_util.h"

void test_common(void) {
	static const int codes[] = {
		WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_IO, WCR_ERR_NOT_FOUND,
		WCR_ERR_EXISTS, WCR_ERR_FORMAT, WCR_ERR_AUTH, WCR_ERR_CRYPTO
	};
	const char* unknown = wcr_strerror(-1000);
	size_t i, j;
	int ok = 1;

	printf("\n== common ==\n");

	check(unknown != NULL && strcmp(unknown, "unknown error") == 0,
		"strerror: unknown code gives \"unknown error\"");
	check(wcr_strerror(1000) != NULL && strcmp(wcr_strerror(1000), "unknown error") == 0,
		"strerror: unknown positive code gives \"unknown error\"");
	check(strcmp(wcr_strerror(1), "unknown error") == 0,
		"strerror: 1 is no longer a known code");

	/* every known code has its own non-empty message, distinct from the others */
	for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
		const char* m = wcr_strerror(codes[i]);
		if (!m || m[0] == '\0' || strcmp(m, "unknown error") == 0) ok = 0;
		for (j = 0; j < i; j++)
			if (m && strcmp(m, wcr_strerror(codes[j])) == 0) ok = 0;
	}
	check(ok, "strerror: every known code has a distinct message");

	check(WCR_OK == 0 && WCR_ERR_ARGS < 0 && WCR_ERR_CRYPTO < 0,
		"codes: 0 is success, negative is error");

	check(strcmp(wcr_version(), WCR_VERSION_STRING) == 0,
		"version: the loaded library matches the headers");
}
