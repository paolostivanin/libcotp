#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include "../otp_internal.h"
#include "../whmac.h"
#include "base32.h"
#include "secure_zero.h"

#define COTP_MAX_VALIDATION_WINDOW 1024

static int validate(const char *code, const char *secret, int64_t timestamp,
                    int64_t max_timestamp, int digits, int period, int algo,
                    int window, int *matched_delta, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    if (matched_delta) *matched_delta = 0;
    if (!code || !secret) {
        *err = INVALID_USER_INPUT;
        return 0;
    }
    if (timestamp < 0) {
        *err = INVALID_COUNTER;
        return 0;
    }
    if (window < -COTP_MAX_VALIDATION_WINDOW || window > COTP_MAX_VALIDATION_WINDOW) {
        *err = INVALID_USER_INPUT;
        return 0;
    }
    if (window < 0) window = -window;

    *err = whmac_check() == -1 ? WCRYPT_VERSION_MISMATCH : cotp_check_totp(timestamp, digits, period, algo);
    if (*err != NO_ERROR) return 0;

    size_t key_len;
    uint8_t *key = cotp_decode_otp_secret(secret, &key_len, err);
    if (!key) return 0;

    int matched = 0;
    if (strnlen(code, (size_t)digits + 1) == (size_t)digits &&
        strspn(code, "0123456789") == (size_t)digits) {
        for (int delta = -window; delta <= window; ++delta) {
            int64_t shift = (int64_t)delta * period;
            if (shift < -timestamp || shift > max_timestamp - timestamp) continue;
            uint64_t counter = (uint64_t)((timestamp + shift) / period);
            char *candidate = cotp_hotp_with_key(key, key_len, counter, digits, algo, false, err);
            if (!candidate) break;
            matched = cotp_timing_safe_memcmp(candidate, code, (size_t)digits) == 0;
            cotp_secure_memzero(candidate, (size_t)digits);
            free(candidate);
            if (matched) {
                if (matched_delta) *matched_delta = delta;
                *err = VALID;
                break;
            }
        }
    }

    cotp_secure_memzero(key, key_len);
    free(key);
    return matched;
}

int validate_totp_in_window(const char *code, const char *secret, long timestamp,
                            int digits, int period, int algo, int window,
                            int *matched_delta, cotp_error_t *err)
{
    return validate(code, secret, timestamp, LONG_MAX, digits, period, algo, window, matched_delta, err);
}

int validate_totp_in_window64(const char *code, const char *secret, int64_t timestamp,
                              int digits, int period, int algo, int window,
                              int *matched_delta, cotp_error_t *err)
{
    return validate(code, secret, timestamp, INT64_MAX, digits, period, algo, window, matched_delta, err);
}
