#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include "../cotp.h"
#include "base32.h"
#include "secure_zero.h"
#include "pct.h"

#define OTPAUTH_PREFIX     "otpauth://"
#define OTPAUTH_PREFIX_LEN 10

// Reusable validation matching otp.c's check_* helpers.
static int validate_algo (int algo)   { return (algo == COTP_SHA1 || algo == COTP_SHA256 || algo == COTP_SHA512); }
static int validate_digits (int d)    { return (d >= MIN_DIGITS && d <= MAX_DIGITS); }
static int validate_period (int p)    { return (p > 0 && p <= 120); }

static int parse_int (const char *s, size_t len, long *out) {
    if (len == 0 || len > 30) return 0;
    char buf[32];
    memcpy (buf, s, len);
    buf[len] = '\0';
    char *end = NULL;
    errno = 0;
    long v = strtol (buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0') return 0;
    *out = v;
    return 1;
}

void
cotp_otpauth_uri_free (cotp_otpauth_uri *u)
{
    if (!u) return;
    cotp_free_secret(u->secret);
    free (u->issuer);
    free (u->account);
    free (u);
}

static cotp_otpauth_uri *
parse (const char *uri, bool strict, cotp_error_t *err)
{
    cotp_error_t local_err = NO_ERROR;
    cotp_error_t *errp = err ? err : &local_err;

    if (uri == NULL || !cotp_ascii_equal(uri, OTPAUTH_PREFIX, OTPAUTH_PREFIX_LEN) ||
        (strict && strchr(uri, '#'))) {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }

    const char *p = uri + OTPAUTH_PREFIX_LEN;

    // Type
    const char *slash = strchr (p, '/');
    if (!slash) { *errp = INVALID_USER_INPUT; return NULL; }
    size_t type_len = (size_t)(slash - p);
    cotp_otpauth_type type;
    if (type_len == 4 && cotp_ascii_equal (p, "totp", 4)) {
        type = COTP_OTPAUTH_TOTP;
    } else if (type_len == 4 && cotp_ascii_equal (p, "hotp", 4)) {
        type = COTP_OTPAUTH_HOTP;
    } else {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }
    p = slash + 1;

    // Label up to '?'
    const char *qmark = strchr (p, '?');
    size_t label_len = qmark ? (size_t)(qmark - p) : strlen (p);

    char *label_issuer_raw = NULL;
    char *label_account_raw = NULL;
    if (label_len > 0) {
        size_t separator = 0;
        size_t split = 0;
        for (; split < label_len; ++split) {
            if (p[split] == ':') {
                separator = 1;
                break;
            }
            if (strict && label_len - split >= 3 && p[split] == '%' &&
                cotp_ascii_equal(p + split + 1, "3a", 2)) {
                separator = 3;
                break;
            }
        }
        if (separator) {
            size_t account_len = label_len - split - separator;
            label_issuer_raw = cotp_pct_decode_n(p, split, errp);
            if (!label_issuer_raw) return NULL;
            label_account_raw = cotp_pct_decode_n(p + split + separator, account_len, errp);
            if (!label_account_raw) {
                free(label_issuer_raw);
                return NULL;
            }
            if (strict) {
                size_t spaces = strspn(label_account_raw, " ");
                memmove(label_account_raw, label_account_raw + spaces,
                        strlen(label_account_raw + spaces) + 1);
            }
            // An empty label issuer (":account") must not shadow &issuer=.
            if (label_issuer_raw[0] == '\0') {
                free (label_issuer_raw);
                label_issuer_raw = NULL;
            }
        } else {
            label_account_raw = cotp_pct_decode_n (p, label_len, errp);
            if (!label_account_raw) return NULL;
        }
    }

    if (strict && (!label_account_raw || !label_account_raw[0] || strchr(label_account_raw, ':') ||
                   (label_issuer_raw && strchr(label_issuer_raw, ':')))) {
        free(label_issuer_raw);
        free(label_account_raw);
        *errp = INVALID_USER_INPUT;
        return NULL;
    }

    cotp_otpauth_uri *u = calloc (1, sizeof (*u));
    if (!u) {
        free (label_issuer_raw);
        free (label_account_raw);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }
    u->type    = type;
    u->issuer  = label_issuer_raw;
    u->account = label_account_raw;
    u->algo    = COTP_SHA1;
    u->digits  = 6;
    u->period  = 30;
    u->counter = 0;

    int saw_counter = 0;
    unsigned int seen = 0;

    // Query string
    if (qmark) {
        const char *qp = qmark + 1;
        while (*qp) {
            const char *amp = strchr (qp, '&');
            size_t seg_len = amp ? (size_t)(amp - qp) : strlen (qp);
            const char *eq = memchr (qp, '=', seg_len);
            if (!eq) {
                // Segment without '=': skip it, but keep parsing the rest.
                if (!amp) break;
                qp = amp + 1;
                continue;
            }
            size_t key_len = (size_t)(eq - qp);
            const char *val = eq + 1;
            size_t val_len = seg_len - key_len - 1;

            if (strict) {
                static const char *const keys[] = {"secret", "issuer", "algorithm", "digits", "period", "counter"};
                for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); ++i) {
                    if (key_len != strlen(keys[i]) || !cotp_ascii_equal(qp, keys[i], key_len)) continue;
                    unsigned int bit = 1u << i;
                    if (seen & bit) {
                        cotp_otpauth_uri_free(u);
                        *errp = INVALID_USER_INPUT;
                        return NULL;
                    }
                    seen |= bit;
                    break;
                }
            }

            if (key_len == 6 && cotp_ascii_equal (qp, "secret", 6)) {
                cotp_free_secret(u->secret);
                u->secret = cotp_pct_decode_n (val, val_len, errp);
                if (!u->secret) { cotp_otpauth_uri_free (u); return NULL; }
            } else if (key_len == 6 && cotp_ascii_equal (qp, "issuer", 6)) {
                if (!u->issuer) {
                    u->issuer = cotp_pct_decode_n (val, val_len, errp);
                    if (!u->issuer) { cotp_otpauth_uri_free (u); return NULL; }
                } else if (strict) {
                    char *issuer = cotp_pct_decode_n(val, val_len, errp);
                    bool matches = issuer && strcmp(issuer, u->issuer) == 0;
                    if (issuer && !matches) *errp = INVALID_USER_INPUT;
                    free(issuer);
                    if (!matches) {
                        cotp_otpauth_uri_free(u);
                        return NULL;
                    }
                }
            } else if (key_len == 9 && cotp_ascii_equal (qp, "algorithm", 9)) {
                if (val_len == 4 && cotp_ascii_equal (val, "sha1", 4))        u->algo = COTP_SHA1;
                else if (val_len == 6 && cotp_ascii_equal (val, "sha256", 6)) u->algo = COTP_SHA256;
                else if (val_len == 6 && cotp_ascii_equal (val, "sha512", 6)) u->algo = COTP_SHA512;
                else { cotp_otpauth_uri_free (u); *errp = INVALID_ALGO; return NULL; }
            } else if (key_len == 6 && cotp_ascii_equal (qp, "digits", 6)) {
                long v;
                if (!parse_int (val, val_len, &v) || v < INT_MIN || v > INT_MAX) {
                    cotp_otpauth_uri_free (u); *errp = INVALID_DIGITS; return NULL;
                }
                u->digits = (int)v;
            } else if (key_len == 6 && cotp_ascii_equal (qp, "period", 6)) {
                long v;
                if (!parse_int (val, val_len, &v) || v < INT_MIN || v > INT_MAX) {
                    cotp_otpauth_uri_free (u); *errp = INVALID_PERIOD; return NULL;
                }
                u->period = (int)v;
            } else if (key_len == 7 && cotp_ascii_equal (qp, "counter", 7)) {
                long v;
                if (!parse_int (val, val_len, &v)) {
                    cotp_otpauth_uri_free (u); *errp = INVALID_COUNTER; return NULL;
                }
                u->counter = v;
                saw_counter = 1;
            }
            // Unknown keys silently ignored.

            if (!amp) break;
            qp = amp + 1;
        }
    }

    // Final validation
    size_t encoded_len, decoded_len;
    *errp = cotp_check_otp_secret(u->secret, &encoded_len, &decoded_len);
    if (*errp != NO_ERROR) {
        if (*errp == EMPTY_STRING) *errp = INVALID_USER_INPUT;
        cotp_otpauth_uri_free(u);
        return NULL;
    }
    if (strict) {
        uint8_t *key = cotp_base32_decode_bytes(u->secret, encoded_len, &decoded_len, errp);
        if (!key) {
            cotp_otpauth_uri_free(u);
            return NULL;
        }
        cotp_secure_memzero(key, decoded_len);
        free(key);
        if (u->digits != 6 && u->digits != 8) {
            cotp_otpauth_uri_free(u);
            *errp = INVALID_DIGITS;
            return NULL;
        }
    }
    if (!validate_algo (u->algo))   { cotp_otpauth_uri_free (u); *errp = INVALID_ALGO;   return NULL; }
    if (!validate_digits (u->digits)) { cotp_otpauth_uri_free (u); *errp = INVALID_DIGITS; return NULL; }
    if (u->type == COTP_OTPAUTH_TOTP && !validate_period (u->period)) {
        cotp_otpauth_uri_free (u); *errp = INVALID_PERIOD; return NULL;
    }
    if (u->type == COTP_OTPAUTH_HOTP) {
        if (!saw_counter) { cotp_otpauth_uri_free (u); *errp = INVALID_COUNTER; return NULL; }
        if (u->counter < 0) { cotp_otpauth_uri_free (u); *errp = INVALID_COUNTER; return NULL; }
    }

    *errp = NO_ERROR;
    return u;
}

cotp_otpauth_uri *cotp_otpauth_uri_parse(const char *uri, cotp_error_t *err)
{
    return parse(uri, false, err);
}

cotp_otpauth_uri *cotp_otpauth_uri_parse_strict(const char *uri, cotp_error_t *err)
{
    return parse(uri, true, err);
}

char *
cotp_otpauth_uri_build (const cotp_otpauth_uri *u, cotp_error_t *err)
{
    cotp_error_t local_err = NO_ERROR;
    cotp_error_t *errp = err ? err : &local_err;

    if (!u) {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }
    if (u->type != COTP_OTPAUTH_TOTP && u->type != COTP_OTPAUTH_HOTP) {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }
    size_t encoded_len, decoded_len;
    *errp = cotp_check_otp_secret(u->secret, &encoded_len, &decoded_len);
    if (*errp != NO_ERROR) {
        if (*errp == EMPTY_STRING) *errp = INVALID_USER_INPUT;
        return NULL;
    }
    if (!validate_algo (u->algo))                                                   { *errp = INVALID_ALGO;       return NULL; }
    if (!validate_digits (u->digits))                                               { *errp = INVALID_DIGITS;     return NULL; }
    if (u->type == COTP_OTPAUTH_TOTP && !validate_period (u->period))               { *errp = INVALID_PERIOD;     return NULL; }
    if (u->type == COTP_OTPAUTH_HOTP && u->counter < 0)                             { *errp = INVALID_COUNTER;    return NULL; }

    const char *type_str = (u->type == COTP_OTPAUTH_TOTP) ? "totp" : "hotp";
    const char *algo_str = (u->algo == COTP_SHA256) ? "SHA256"
                          : (u->algo == COTP_SHA512) ? "SHA512" : "SHA1";

    // Encode each label component; the ':' separator between issuer and account is added literally below.
    // Same encoded string is reused for both the label-form ("Issuer:Account") and the &issuer= query param.
    char *enc_issuer        = u->issuer  ? cotp_pct_encode (u->issuer)  : NULL;
    char *enc_account_label = u->account ? cotp_pct_encode (u->account) : NULL;
    char *enc_secret        = cotp_pct_encode (u->secret);

    if (!enc_secret || (u->issuer && !enc_issuer) || (u->account && !enc_account_label)) {
        free (enc_issuer); free (enc_account_label); cotp_free_secret (enc_secret);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    // Two-pass snprintf: measure, then format.
    // Format: otpauth://TYPE/[ISSUER:]ACCOUNT?secret=...&algorithm=...&digits=...&[period|counter]=...&[issuer=...]
    int n;
    if (u->type == COTP_OTPAUTH_TOTP) {
        n = snprintf (NULL, 0, "otpauth://%s/%s%s%s?secret=%s&algorithm=%s&digits=%d&period=%d%s%s",
                      type_str,
                      enc_issuer ? enc_issuer : "",
                      enc_issuer ? ":" : "",
                      enc_account_label ? enc_account_label : "",
                      enc_secret, algo_str, u->digits, u->period,
                      enc_issuer ? "&issuer=" : "",
                      enc_issuer ? enc_issuer : "");
    } else {
        n = snprintf (NULL, 0, "otpauth://%s/%s%s%s?secret=%s&algorithm=%s&digits=%d&counter=%ld%s%s",
                      type_str,
                      enc_issuer ? enc_issuer : "",
                      enc_issuer ? ":" : "",
                      enc_account_label ? enc_account_label : "",
                      enc_secret, algo_str, u->digits, u->counter,
                      enc_issuer ? "&issuer=" : "",
                      enc_issuer ? enc_issuer : "");
    }
    if (n < 0) {
        free (enc_issuer); free (enc_account_label); cotp_free_secret (enc_secret);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    char *out = malloc ((size_t)n + 1);
    if (!out) {
        free (enc_issuer); free (enc_account_label); cotp_free_secret (enc_secret);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    if (u->type == COTP_OTPAUTH_TOTP) {
        snprintf (out, (size_t)n + 1, "otpauth://%s/%s%s%s?secret=%s&algorithm=%s&digits=%d&period=%d%s%s",
                  type_str,
                  enc_issuer ? enc_issuer : "",
                  enc_issuer ? ":" : "",
                  enc_account_label ? enc_account_label : "",
                  enc_secret, algo_str, u->digits, u->period,
                  enc_issuer ? "&issuer=" : "",
                  enc_issuer ? enc_issuer : "");
    } else {
        snprintf (out, (size_t)n + 1, "otpauth://%s/%s%s%s?secret=%s&algorithm=%s&digits=%d&counter=%ld%s%s",
                  type_str,
                  enc_issuer ? enc_issuer : "",
                  enc_issuer ? ":" : "",
                  enc_account_label ? enc_account_label : "",
                  enc_secret, algo_str, u->digits, u->counter,
                  enc_issuer ? "&issuer=" : "",
                  enc_issuer ? enc_issuer : "");
    }

    free (enc_issuer);
    free (enc_account_label);
    cotp_free_secret (enc_secret);

    *errp = NO_ERROR;
    return out;
}
