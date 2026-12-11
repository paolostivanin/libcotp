#include <stdlib.h>
#include <string.h>
#include "pct.h"
#include "secure_zero.h"

static unsigned char ascii_lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

bool cotp_ascii_equal(const char *text, const char *literal, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        if (!text[i] || ascii_lower((unsigned char)text[i]) != (unsigned char)literal[i]) return false;
    }
    return true;
}

static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = ascii_lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

char *cotp_pct_decode_n(const char *in, size_t len, cotp_error_t *err)
{
    if (len == SIZE_MAX) {
        *err = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }
    char *out = malloc(len + 1);
    if (!out) {
        *err = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    size_t written = 0;
    size_t i = 0;
    while (i < len) {
        if (in[i] != '%') {
            out[written++] = in[i++];
            continue;
        }
        if (len - i < 3) break;
        int hi = hex_value((unsigned char)in[i + 1]);
        int lo = hex_value((unsigned char)in[i + 2]);
        if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) break;
        out[written++] = (char)((hi << 4) + lo);
        i += 3;
    }
    if (i != len) {
        cotp_secure_memzero(out, written);
        free(out);
        *err = INVALID_USER_INPUT;
        return NULL;
    }
    out[written] = '\0';
    return out;
}

char *cotp_pct_encode(const char *in)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t len = strlen(in);
    if (len > (SIZE_MAX - 1) / 3) return NULL;
    char *out = malloc(len * 3 + 1);
    if (!out) return NULL;

    size_t j = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)in[i];
        unsigned char lower = ascii_lower(c);
        if ((lower >= 'a' && lower <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out[j++] = (char)c;
        } else {
            out[j++] = '%';
            out[j++] = hex[c >> 4];
            out[j++] = hex[c & 15u];
        }
    }
    out[j] = '\0';
    return out;
}

void cotp_free_secret(char *secret)
{
    if (secret) cotp_secure_memzero(secret, strlen(secret));
    free(secret);
}
