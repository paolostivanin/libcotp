#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "otp_internal.h"
#include "whmac.h"
#include "utils/base32.h"
#include "utils/secure_zero.h"

static cotp_error_t check_hotp(int digits, int algo)
{
    if (algo != COTP_SHA1 && algo != COTP_SHA256 && algo != COTP_SHA512) return INVALID_ALGO;
    if (digits < MIN_DIGITS || digits > MAX_DIGITS) return INVALID_DIGITS;
    return NO_ERROR;
}

cotp_error_t cotp_check_totp(int64_t timestamp, int digits, int period, int algo)
{
    if (digits < MIN_DIGITS || digits > MAX_DIGITS) return INVALID_DIGITS;
    if (period <= 0 || period > 120) return INVALID_PERIOD;
    if (timestamp < 0) return INVALID_COUNTER;
    return check_hotp(digits, algo);
}

char *cotp_hotp_with_key(const uint8_t *key, size_t key_len, uint64_t counter,
                        int digits, int algo, bool steam, cotp_error_t *err)
{
    whmac_handle_t *handle = whmac_gethandle(algo);
    *err = WHMAC_ERROR;
    if (!handle) return NULL;

    uint8_t message[8];
    for (size_t i = sizeof(message); i > 0; --i) {
        message[i - 1] = (uint8_t)counter;
        counter >>= 8;
    }

    uint8_t mac[64];
    ssize_t len = -1;
    if (whmac_setkey(handle, key, key_len) == NO_ERROR &&
        whmac_update(handle, message, sizeof(message)) == NO_ERROR) {
        len = whmac_finalize(handle, mac, sizeof(mac));
    }
    size_t expected = whmac_getlen(handle);
    whmac_freehandle(handle);
    if (len < 4 || (size_t)len != expected || (size_t)len > sizeof(mac)) {
        cotp_secure_memzero(mac, sizeof(mac));
        return NULL;
    }

    size_t offset = mac[len - 1] & 15u;
    if (offset + 4 > (size_t)len) {
        cotp_secure_memzero(mac, sizeof(mac));
        return NULL;
    }

    uint32_t value = mac[offset] & 127u;
    for (size_t i = 1; i < 4; ++i) value = (value << 8) | mac[offset + i];
    cotp_secure_memzero(mac, sizeof(mac));

    char *code = calloc((size_t)digits + 1, 1);
    if (!code) {
        *err = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    const char *alphabet = steam ? "23456789BCDFGHJKMNPQRTVWXY" : "0123456789";
    uint32_t radix = steam ? 26u : 10u;
    for (int i = 0; i < digits; ++i) {
        code[steam ? i : digits - i - 1] = alphabet[value % radix];
        value /= radix;
    }
    *err = NO_ERROR;
    return code;
}

static char *generate(const char *secret, uint64_t counter, int digits, int algo,
                      bool steam, cotp_error_t *err)
{
    size_t key_len;
    uint8_t *key = cotp_decode_otp_secret(secret, &key_len, err);
    if (!key) return NULL;
    char *code = cotp_hotp_with_key(key, key_len, counter, digits, algo, steam, err);
    cotp_secure_memzero(key, key_len);
    free(key);
    return code;
}

static cotp_error_t check_secret_argument(const char *secret)
{
    if (!secret) return INVALID_USER_INPUT;
    return whmac_check() == -1 ? WCRYPT_VERSION_MISMATCH : NO_ERROR;
}

static char *hotp(const char *secret, uint64_t counter, bool negative, int digits,
                  int algo, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    *err = check_secret_argument(secret);
    if (*err == NO_ERROR) *err = check_hotp(digits, algo);
    if (*err != NO_ERROR) return NULL;
    if (negative) {
        *err = INVALID_COUNTER;
        return NULL;
    }
    return generate(secret, counter, digits, algo, false, err);
}

char *get_hotp_u64(const char *secret, uint64_t counter, int digits, int algo, cotp_error_t *err)
{
    return hotp(secret, counter, false, digits, algo, err);
}

char *get_hotp(const char *secret, long counter, int digits, int algo, cotp_error_t *err)
{
    return hotp(secret, (uint64_t)counter, counter < 0, digits, algo, err);
}

static char *totp(const char *secret, int64_t timestamp, int digits, int period,
                  int algo, bool steam, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    *err = check_secret_argument(secret);
    if (*err == NO_ERROR) *err = cotp_check_totp(timestamp, digits, period, algo);
    if (*err != NO_ERROR) return NULL;
    return generate(secret, (uint64_t)(timestamp / period), digits, algo, steam, err);
}

char *get_totp_at64(const char *secret, int64_t timestamp, int digits, int period,
                    int algo, cotp_error_t *err)
{
    return totp(secret, timestamp, digits, period, algo, false, err);
}

char *get_totp_at(const char *secret, long timestamp, int digits, int period,
                  int algo, cotp_error_t *err)
{
    return get_totp_at64(secret, timestamp, digits, period, algo, err);
}

char *get_totp(const char *secret, int digits, int period, int algo, cotp_error_t *err)
{
    return get_totp_at64(secret, (int64_t)time(NULL), digits, period, algo, err);
}

char *get_steam_totp_at64(const char *secret, int64_t timestamp, int period, cotp_error_t *err)
{
    return totp(secret, timestamp, 5, period, COTP_SHA1, true, err);
}

char *get_steam_totp_at(const char *secret, long timestamp, int period, cotp_error_t *err)
{
    return get_steam_totp_at64(secret, timestamp, period, err);
}

char *get_steam_totp(const char *secret, int period, cotp_error_t *err)
{
    return get_steam_totp_at64(secret, (int64_t)time(NULL), period, err);
}

int64_t
otp_to_int (const char   *otp,
            cotp_error_t *err_code)
{
    cotp_error_t local_err = NO_ERROR;
    cotp_error_t *errp = err_code ? err_code : &local_err;

    if (otp == NULL) {
        *errp = INVALID_USER_INPUT;
        return -1;
    }

    size_t len = strlen (otp);
    if (len < MIN_DIGITS || len > MAX_DIGITS) {
        *errp = INVALID_USER_INPUT;
        return -1;
    }

    for (size_t i = 0; i < len; i++) {
        if (!isdigit((unsigned char)otp[i])) {
            *errp = INVALID_USER_INPUT;
            return -1;
        }
    }

    if (otp[0] == '0') {
        *errp = MISSING_LEADING_ZERO;
    } else {
        *errp = NO_ERROR;
    }

    return strtoll (otp, NULL, 10);
}
