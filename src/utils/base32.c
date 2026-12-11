#include <stdlib.h>
#include <string.h>
#include "base32.h"

#define MAX_ENCODE_INPUT_LEN (64u * 1024u * 1024u)
#define MAX_ENCODED_LEN (((MAX_ENCODE_INPUT_LEN + 4u) / 5u) * 8u)

static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

static int symbol(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

static bool inspect(const char *text, size_t len, bool strict, size_t *symbols)
{
    size_t count = 0, padding = 0;
    int last = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (!strict && c == ' ') continue;
        if (c == '=') {
            if (++padding > 6) return false;
            continue;
        }
        last = symbol(c);
        if (padding || last < 0) return false;
        ++count;
    }

    size_t tail = count % 8;
    if (padding && ((tail + padding != 8) || padding == 2 || padding == 5)) return false;
    if (strict) {
        if (tail == 1 || tail == 3 || tail == 6) return false;
        unsigned int unused = (unsigned int)((tail * 5) % 8);
        if ((unsigned int)last & ((1u << unused) - 1u)) return false;
    }
    *symbols = count;
    return true;
}

static uint8_t *decode(const char *text, size_t len, size_t bytes, cotp_error_t *err)
{
    uint8_t *out = calloc(bytes + 1, 1);
    if (!out) {
        *err = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    unsigned int bits = 0;
    uint32_t buffer = 0;
    size_t written = 0;
    for (size_t i = 0; i < len && written < bytes; ++i) {
        if (text[i] == ' ') continue;
        buffer = (buffer << 5) | (unsigned int)symbol((unsigned char)text[i]);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out[written++] = (uint8_t)(buffer >> bits);
        }
    }
    *err = NO_ERROR;
    return out;
}

static char *encode(const uint8_t *data, size_t len, cotp_error_t *err)
{
    size_t chars = ((len + 4) / 5) * 8;
    char *out = malloc(chars + 1);
    if (!out) {
        *err = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    unsigned int bits = 0;
    uint32_t buffer = 0;
    size_t written = 0;
    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[written++] = alphabet[(buffer >> bits) & 31u];
        }
    }
    if (bits) out[written++] = alphabet[(buffer << (5 - bits)) & 31u];
    while (written < chars) out[written++] = '=';
    out[written] = '\0';
    *err = NO_ERROR;
    return out;
}

static char *encode_input(const uint8_t *data, size_t len, bool legacy, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    if (!data || len > MAX_ENCODE_INPUT_LEN) {
        *err = INVALID_USER_INPUT;
        return NULL;
    }

    size_t supplied = len;
    if (legacy && len && !data[len - 1] && !memchr(data, 0, len - 1)) --len;
    char *out = encode(data, len, err);
    if (out && !supplied && legacy) *err = EMPTY_STRING;
    return out;
}

char *base32_encode(const uint8_t *data, size_t len, cotp_error_t *err)
{
    return encode_input(data, len, true, err);
}

char *cotp_base32_encode_bytes(const uint8_t *data, size_t len, cotp_error_t *err)
{
    return encode_input(data, len, false, err);
}

static uint8_t *decode_input(const char *text, size_t len, bool strict,
                             size_t *out_len, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    if (out_len) *out_len = 0;
    if (!text || len > MAX_ENCODED_LEN + (strict ? 0u : 1u)) {
        *err = INVALID_USER_INPUT;
        return NULL;
    }

    size_t supplied = len;
    if (!strict) {
        const char *end = memchr(text, '\0', len);
        if (end) len = (size_t)(end - text);
    }
    size_t symbols;
    if (len > MAX_ENCODED_LEN || !inspect(text, len, strict, &symbols)) {
        *err = INVALID_B32_INPUT;
        return NULL;
    }
    uint8_t *out = decode(text, len, (symbols * 5) / 8, err);
    if (out) {
        if (out_len) *out_len = (symbols * 5) / 8;
        if (!supplied && !strict) *err = EMPTY_STRING;
    }
    return out;
}

uint8_t *base32_decode(const char *text, size_t len, cotp_error_t *err)
{
    return decode_input(text, len, false, NULL, err);
}

uint8_t *cotp_base32_decode_bytes(const char *text, size_t len, size_t *out_len, cotp_error_t *err)
{
    return decode_input(text, len, true, out_len, err);
}

bool is_string_valid_b32(const char *text)
{
    size_t symbols;
    return text && inspect(text, strlen(text), false, &symbols);
}

cotp_error_t cotp_inspect_base32_secret(const char *text, size_t *encoded_len, size_t *decoded_len)
{
    if (!text) return INVALID_USER_INPUT;
    size_t len = strnlen(text, MAX_ENCODED_LEN + 1);
    if (len > MAX_ENCODED_LEN) return INVALID_USER_INPUT;
    size_t symbols;
    if (!inspect(text, len, false, &symbols)) return INVALID_B32_INPUT;
    if (!symbols) return EMPTY_STRING;
    *encoded_len = len;
    *decoded_len = (symbols * 5) / 8;
    return NO_ERROR;
}

cotp_error_t cotp_check_otp_secret(const char *text, size_t *encoded_len, size_t *decoded_len)
{
    cotp_error_t status = cotp_inspect_base32_secret(text, encoded_len, decoded_len);
    if (status == NO_ERROR && !*decoded_len) return INVALID_B32_INPUT;
    return status;
}

uint8_t *cotp_decode_otp_secret(const char *text, size_t *bytes, cotp_error_t *err)
{
    size_t len;
    *err = cotp_check_otp_secret(text, &len, bytes);
    if (*err != NO_ERROR) return NULL;
    return decode(text, len, *bytes, err);
}
