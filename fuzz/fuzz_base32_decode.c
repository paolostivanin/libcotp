#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cotp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 4096) return 0;
    uint8_t *decoded = base32_decode((const char *)data, size, NULL);
    free(decoded);
    decoded = cotp_base32_decode_bytes((const char *)data, size, NULL, NULL);
    free(decoded);

    char *s = malloc(size + 1);
    if (!s) return 0;
    memcpy(s, data, size);
    s[size] = '\0';
    decoded = base32_decode(s, size + 1, NULL);
    free(decoded);
    free(s);
    return 0;
}
