#include <wrapcrypt/aes.h>
#include <stdlib.h>

int main() {
	AES_KEY key;
	unsigned char* key_bytes = (unsigned char*)malloc(sizeof(unsigned char) * AES_128_BYTES);
	set_aes_key(&key_bytes, 16, &key, NULL);

	return 0;
}
