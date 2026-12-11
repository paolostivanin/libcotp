#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cotp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 4096) return 0;

    char *legacy = base32_encode(data, size, NULL);
    free(legacy);

    char *encoded = cotp_base32_encode_bytes(data, size, NULL);
    if (!encoded) return 0;
    size_t decoded_len;
    uint8_t *decoded = cotp_base32_decode_bytes(encoded, strlen(encoded), &decoded_len, NULL);
    if (!decoded || decoded_len != size || memcmp(decoded, data, size)) abort();
    free(decoded);
    free(encoded);
    return 0;
}
