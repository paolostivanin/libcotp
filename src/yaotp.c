#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "cotp.h"
#include "whash.h"
#include "whmac.h"
#include "utils/base32.h"
#include "utils/secure_zero.h"

#define YAOTP_KEY_BYTES 16
#define YAOTP_TRAILER_BYTES 26
#define SHA256_BYTES 32

/* The low 12 bits store the unaugmented remainder of the preceding bits
   divided by x^12 + x^11 + x^7 + x^6 + x^5 + x^4 + x + 1 in GF(2). */
static bool checksum_matches(const uint8_t *blob, size_t len)
{
    uint16_t remainder = 0;
    for (size_t byte = 0; byte < len - 1; ++byte) {
        unsigned int first_unused_bit = byte == len - 2 ? 4 : 0;
        for (unsigned int bit = 8; bit > first_unused_bit; --bit) {
            remainder = (uint16_t)((remainder << 1) | ((blob[byte] >> (bit - 1)) & 1u));
            if (remainder & 0x1000u) remainder ^= 0x18f3u;
        }
    }
    uint16_t stored = (uint16_t)(((blob[len - 2] & 15u) << 8) | blob[len - 1]);
    return remainder == stored;
}

static int read_secret(const char *text, uint8_t key[YAOTP_KEY_BYTES], cotp_error_t *err)
{
    size_t len, bytes;
    *err = cotp_inspect_base32_secret(text, &len, &bytes);
    if (*err == EMPTY_STRING || (*err == NO_ERROR && bytes < YAOTP_TRAILER_BYTES)) {
        *err = INVALID_YAOTP_SECRET_LENGTH;
    }
    if (*err != NO_ERROR) return -1;

    uint8_t *blob = base32_decode(text, len, err);
    if (!blob) return -1;

    int pin_len = (blob[bytes - 2] >> 4) + 1;
    if (!checksum_matches(blob, bytes)) *err = INVALID_YAOTP_SECRET_CRC;
    else if (pin_len < COTP_YAOTP_MIN_PIN_LENGTH) *err = INVALID_YAOTP_PIN;
    else if (key) memcpy(key, blob + bytes - YAOTP_TRAILER_BYTES, YAOTP_KEY_BYTES);

    cotp_secure_memzero(blob, bytes);
    free(blob);
    return *err == NO_ERROR ? pin_len : -1;
}

int cotp_yaotp_secret_pin_length(const char *text, cotp_error_t *err)
{
    cotp_error_t local;
    return read_secret(text, NULL, err ? err : &local);
}

static char *generate(const uint8_t key[YAOTP_KEY_BYTES], const char *pin,
                      size_t pin_len, int64_t timestamp, cotp_error_t *err)
{
    uint8_t seed[COTP_YAOTP_MAX_PIN_LENGTH + YAOTP_KEY_BYTES];
    memcpy(seed, pin, pin_len);
    memcpy(seed + pin_len, key, YAOTP_KEY_BYTES);

    uint8_t digest[SHA256_BYTES];
    int status = whash_sha256(seed, pin_len + YAOTP_KEY_BYTES, digest);
    cotp_secure_memzero(seed, sizeof(seed));

    uint64_t step = (uint64_t)(timestamp / COTP_YAOTP_PERIOD);
    uint8_t message[8];
    for (size_t i = sizeof(message); i > 0; --i) {
        message[i - 1] = (uint8_t)step;
        step >>= 8;
    }

    uint8_t mac[SHA256_BYTES];
    ssize_t written = -1;
    if (!status) {
        whmac_handle_t *handle = whmac_gethandle(COTP_SHA256);
        if (handle) {
            /* Yandex's derivation omits the first digest octet when it is zero. */
            size_t skip = digest[0] == 0;
            if (whmac_setkey(handle, digest + skip, sizeof(digest) - skip) == NO_ERROR &&
                whmac_update(handle, message, sizeof(message)) == NO_ERROR) {
                written = whmac_finalize(handle, mac, sizeof(mac));
            }
            whmac_freehandle(handle);
        }
    }
    cotp_secure_memzero(digest, sizeof(digest));

    if (written != SHA256_BYTES) {
        cotp_secure_memzero(mac, sizeof(mac));
        *err = WHMAC_ERROR;
        return NULL;
    }

    size_t start = mac[SHA256_BYTES - 1] % 16;
    uint64_t number = mac[start] & 127u;
    for (size_t i = 1; i < 8; ++i) number = (number << 8) | mac[start + i];
    cotp_secure_memzero(mac, sizeof(mac));

    char *code = malloc(COTP_YAOTP_DIGITS + 1);
    if (!code) {
        *err = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }
    for (size_t i = COTP_YAOTP_DIGITS; i > 0; --i) {
        code[i - 1] = (char)('a' + number % 26);
        number /= 26;
    }
    code[COTP_YAOTP_DIGITS] = '\0';
    *err = NO_ERROR;
    return code;
}

static cotp_error_t check_arguments(const void *secret, const char *pin, int64_t timestamp)
{
    if (!secret || !pin) return INVALID_USER_INPUT;
    if (whmac_check() == -1) return WCRYPT_VERSION_MISMATCH;
    if (timestamp < 0) return INVALID_COUNTER;
    return NO_ERROR;
}

static size_t pin_size(const char *pin)
{
    size_t len = strnlen(pin, COTP_YAOTP_MAX_PIN_LENGTH + 1);
    if (len < COTP_YAOTP_MIN_PIN_LENGTH || len > COTP_YAOTP_MAX_PIN_LENGTH ||
        strspn(pin, "0123456789") != len) return 0;
    return len;
}

char *get_yaotp_at64(const char *secret, const char *pin, int64_t timestamp, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    *err = check_arguments(secret, pin, timestamp);
    if (*err != NO_ERROR) return NULL;

    uint8_t key[YAOTP_KEY_BYTES];
    int expected = read_secret(secret, key, err);
    if (expected < 0) return NULL;

    size_t len = pin_size(pin);
    char *code = NULL;
    if (len == (size_t)expected) code = generate(key, pin, len, timestamp, err);
    else *err = INVALID_YAOTP_PIN;
    cotp_secure_memzero(key, sizeof(key));
    return code;
}

char *get_yaotp_raw_at(const uint8_t *key, size_t key_len, const char *pin,
                       int64_t timestamp, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    *err = check_arguments(key, pin, timestamp);
    if (*err != NO_ERROR) return NULL;
    if (key_len != YAOTP_KEY_BYTES) {
        *err = INVALID_YAOTP_SECRET_LENGTH;
        return NULL;
    }
    size_t len = pin_size(pin);
    if (!len) {
        *err = INVALID_YAOTP_PIN;
        return NULL;
    }
    return generate(key, pin, len, timestamp, err);
}

char *get_yaotp_at(const char *secret, const char *pin, long timestamp, cotp_error_t *err)
{
    return get_yaotp_at64(secret, pin, timestamp, err);
}

char *get_yaotp(const char *secret, const char *pin, cotp_error_t *err)
{
    return get_yaotp_at64(secret, pin, (int64_t)time(NULL), err);
}
